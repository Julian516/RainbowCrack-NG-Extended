/*
   RainbowCrack - a general propose implementation of Philippe Oechslin's faster time-memory trade-off technique.

   Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
*/

#ifdef _WIN32
	#pragma warning(disable : 4786)
#endif

#ifdef _WIN32
	#include <windows.h>
#else
	#include <unistd.h>
#endif
#include "CoverageBitmap.h"
#include "TableProfile.h"
#include "Workers.h"
#include "FileIntegrity.h"
#include "Telemetry.h"

#include <cstring>
#include <charconv>
#include "ChainWalkContext.h"

#include <thread>
#include <atomic>
#include <vector>
#include <chrono>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstdint>
#include <numeric>
#include <stdexcept>
#include <memory>
#include <filesystem>
#include <csignal>

namespace {
std::atomic<int> stopSignal{0};
static_assert(std::atomic<int>::is_always_lock_free, "signal handler needs a lock-free flag");
void requestStop(int signal) { stopSignal.store(signal, std::memory_order_relaxed); }

int integerArgument(const char* text) {
	int value;
	const char* end = text+std::strlen(text);
	auto parsed = std::from_chars(text,end,value);
	if (parsed.ec != std::errc{} || parsed.ptr != end || value < 0)
		throw std::invalid_argument(std::string("invalid nonnegative integer: ")+text);
	return value;
}
bool safeMetricsPath(const std::string& path, const std::string& table) {
	namespace fs = std::filesystem;
	auto output = fs::weakly_canonical(fs::absolute(path));
	if (fs::exists(output) && !fs::is_regular_file(output)) return false;
	for (const std::string& name : {table, table + ".coverage.bin", table + ".hashed-coverage.bin", table + ".argon2", table + ".integrity", table + ".params", table + ".lock", std::string("charset.txt")}) {
		auto reserved = fs::weakly_canonical(fs::absolute(name));
#ifdef _WIN32
		if (CompareStringOrdinal(output.c_str(), -1, reserved.c_str(), -1, TRUE) == CSTR_EQUAL) return false;
#endif
		if (output == reserved || (fs::exists(output) && fs::exists(reserved) && fs::equivalent(output, reserved)))
			return false;
	}
	return true;
}
}

void Usage()
{
	Logo();

	printf("usage: rtgen hash_algorithm \\\n");
	printf("             plain_charset plain_len_min plain_len_max \\\n");
	printf("             rainbow_table_index \\\n");
	printf("             rainbow_chain_length rainbow_chain_count \\\n");
	printf("             file_title_suffix\n");
	printf("       rtgen hash_algorithm \\\n");
	printf("             plain_charset plain_len_min plain_len_max \\\n");
	printf("             rainbow_table_index \\\n");
	printf("             -bench [repetitions]\n");
	printf("\n");

	CHashRoutine hr;
	printf("hash_algorithm:       available: %s\n", hr.GetAllHashRoutineName().c_str());
	printf("plain_charset:        use any charset name in charset.txt here\n");
	printf("                      use \"byte\" to specify all 256 characters as the charset of the plaintext\n");
	printf("plain_len_min:        min length of the plaintext\n");
	printf("plain_len_max:        max length of the plaintext\n");
	printf("rainbow_table_index:  index of the rainbow table\n");
	printf("rainbow_chain_length: length of the rainbow chain\n");
	printf("rainbow_chain_count:  count of the rainbow chain to generate\n");
	printf("file_title_suffix:    the string appended to the file title\n");
	printf("                      add your comment of the generated rainbow table here\n");
	printf("-bench [repetitions]: total operations per phase, shared across --threads (default 25 for Argon2id)\n");
	printf("resource options: --metrics-json PATH --memory-limit MiB --argon2-m KiB --argon2-t passes --argon2-p lanes\n");
	printf("generation options: --threads N --start-chain N --coverage\n");
	printf("  --metrics-file PATH   publish native Prometheus snapshots (default off)\n");
	printf("  --metrics-interval N  seconds between snapshots (default 5)\n");
	printf("  --metrics-per-thread  include individual worker counters\n");

	printf("\n");
	printf("example: rtgen lm alpha 1 7 0 100 16 test\n");
	printf("         rtgen md5 byte 4 4 0 100 16 test\n");
	printf("         rtgen sha1 numeric 1 10 0 100 16 test\n");
	printf("         rtgen lm alpha 1 7 0 -bench\n");
}

static bool Bench(string sHashRoutineName, string sCharsetName, int nPlainLenMin, int nPlainLenMax,
                  int nRainbowTableIndex, int repetitions, mirage::RunMetrics& report)
{
	// Setup CChainWalkContext
	if (!CChainWalkContext::SetHashRoutine(sHashRoutineName))
	{
		printf("hash routine %s not supported\n", sHashRoutineName.c_str());
		return false;
	}
	if (!CChainWalkContext::SetPlainCharset(sCharsetName, nPlainLenMin, nPlainLenMax))
		return false;
	if (!CChainWalkContext::SetRainbowTableIndex(nRainbowTableIndex))
	{
		printf("invalid rainbow table index %d\n", nRainbowTableIndex);
		return false;
	}

	using Clock = std::chrono::steady_clock;
	const int workers = std::min(report.threads, repetitions);
	report.counters["benchmark_workers"] = workers;
	report.workUnit = "hashes";
	auto measure = [&](auto operation, const char* phase) {
		std::vector<CChainWalkContext> contexts(workers);
		for (int id = 0; id < workers; ++id) {
			contexts[id].SetIndex(id % CChainWalkContext::GetPlainSpaceTotal());
			contexts[id].IndexToPlain();
		}
		const auto start = Clock::now();
		mirage::runWorkers(workers, [&](int id) {
			const int count = repetitions / workers + (id < repetitions % workers);
			operation(contexts[id], count);
		});
		const std::chrono::duration<double> elapsed = Clock::now() - start;
		if (elapsed.count() <= 0) throw std::runtime_error("benchmark below clock resolution");
		report.measurements[std::string(phase) + "_seconds"] = elapsed.count();
		report.workCount = (report.counters["hashes"] += repetitions);
		printf("%s %s speed: %.3f / s\n", sHashRoutineName.c_str(), phase, repetitions / elapsed.count());
	};
	measure([](CChainWalkContext& context, int count) {
		for (int i = 0; i < count; ++i) context.PlainToHash();
	}, "hash");
	measure([](CChainWalkContext& context, int count) {
		for (int i = 0; i < count; ++i) {
			context.IndexToPlain();
			context.PlainToHash();
			context.HashToIndex(i);
		}
	}, "step");
	report.counters["reductions"] = repetitions;
	return true;
}

static int generate(int argc, char* argv[], mirage::RunMetrics& report)
{
	report.protect("charset.txt");
	auto profile = argc > 1 ? mirage::generationProfile(argv[1], report) : std::nullopt;
	if (profile) {
		mirage::describeProfile(report,*profile);
		if (std::string(argv[1]) == mirage::customRoutine) mirage::configuredProfile = profile;
	}
	if (argc > 1) report.parameters["algorithm"] = argv[1];
	if (argc >= 7 && strcmp(argv[6], "-bench") == 0)
	{
		int repetitions = profile ? 25 : 2500000;
		if (argc > 8)
		{
			Usage();
			return 1;
		}
		if (argc == 8)
		{
			const char* end = argv[7] + strlen(argv[7]);
			const auto parsed = std::from_chars(argv[7], end, repetitions);
			if (parsed.ec != std::errc{} || parsed.ptr != end || repetitions < 1)
			{
				fprintf(stderr, "Benchmark repetitions must be a positive integer\n");
				return 1;
			}
		}
		if (report.resume) throw std::invalid_argument("-bench cannot resume a table");
		if (profile) report.requireMemory(std::uint64_t(profile->memoryKiB) * 1024 * std::min(report.threads, repetitions));
		report.parameters["benchmark_repetitions"] = std::to_string(repetitions);
		bool ok = Bench(argv[1], argv[2], integerArgument(argv[3]), integerArgument(argv[4]), integerArgument(argv[5]), repetitions, report);
		return ok ? 0 : 1;
	}

	// Validate mandatory arguments
	if (argc < 9)
	{
		Usage();
		return 1;
	}

	// Optional arguments
	const int threadCount = report.threads;
	uint64_t startChain = 0;

	bool startChainProvided = false;
	bool coverageEnabled = false;
	mirage::MetricsOptions metrics;

	// Parse optional arguments
	for (int i = 9; i < argc; ++i)
	{
		std::string option = argv[i];

		if (option == "--coverage")
		{
			coverageEnabled = true;
		}
		else if (option == "--metrics-file") {
			if (++i == argc || !*argv[i] || strncmp(argv[i], "--", 2) == 0) {
				fprintf(stderr, "--metrics-file requires a path\n");
				return 1;
			}
			metrics.file = argv[i];
		}
		else if (option == "--metrics-interval") {
			if (++i == argc) { fprintf(stderr, "--metrics-interval requires seconds\n"); return 1; }
			const char* end = argv[i] + strlen(argv[i]);
			auto parsed = std::from_chars(argv[i], end, metrics.interval);
			if (parsed.ec != std::errc{} || parsed.ptr != end || metrics.interval < 1) {
				fprintf(stderr, "--metrics-interval requires a positive integer in seconds\n");
				return 1;
			}
		}
		else if (option == "--metrics-per-thread") metrics.perThread = true;
		else if (option == "--start-chain")
		{
			if (i + 1 >= argc)
			{
				fprintf(stderr, "Missing value for --start-chain\n");
				return 1;
			}

			const char* input = argv[++i];

			const char* end = input + std::strlen(input);
			const auto parsed = std::from_chars(input, end, startChain);
			if (startChainProvided || parsed.ec != std::errc{} || parsed.ptr != end)
			{
				fprintf(stderr, "Invalid start-chain\n");
				return 1;
			}

			startChainProvided = true;
		}
		else
		{
			fprintf(stderr, "Unknown option: %s\n", option.c_str());
			return 1;
		}
	}

	string sHashRoutineName  = argv[1];
	string sCharsetName      = argv[2];
	int nPlainLenMin         = integerArgument(argv[3]);
	int nPlainLenMax         = integerArgument(argv[4]);
	int nRainbowTableIndex   = integerArgument(argv[5]);

	int nRainbowChainLen     = integerArgument(argv[6]);
	int nRainbowChainCount   = integerArgument(argv[7]);
	string sFileTitleSuffix  = argv[8];
	if (sFileTitleSuffix.find_first_of("/\\") != string::npos)
		throw std::invalid_argument("table suffix must be a filename component");

	report.parameters["charset"] = sCharsetName;
	report.parameters["plain_length_min"] = std::to_string(nPlainLenMin);
	report.parameters["plain_length_max"] = std::to_string(nPlainLenMax);
	report.parameters["table_index"] = std::to_string(nRainbowTableIndex);
	report.parameters["start_chain"] = std::to_string(startChain);
	report.parameters["coverage"] = coverageEnabled ? "true" : "false";
	report.parameters["chain_length"] = std::to_string(nRainbowChainLen);
	report.parameters["chains_target"] = std::to_string(nRainbowChainCount);
	// nRainbowChainCount check
	if (nRainbowChainCount >= 134217728)
	{
		printf("this will generate a table larger than 2GB, which is not supported\n");
		printf("please use a smaller rainbow_chain_count(less than 134217728)\n");
		return 1;
	}

	// Setup CChainWalkContext
	if (!CChainWalkContext::SetHashRoutine(sHashRoutineName))
	{
		fprintf(stderr, "hash routine %s not supported\n", sHashRoutineName.c_str());
		return 1;
	}
	if (!CChainWalkContext::SetPlainCharset(sCharsetName, nPlainLenMin, nPlainLenMax))
		return 1;
	if (!CChainWalkContext::SetRainbowTableIndex(nRainbowTableIndex))
	{
		printf("invalid rainbow table index %d\n", nRainbowTableIndex);
		return 1;
	}
	CChainWalkContext::Dump();

	const uint64_t space =
		CChainWalkContext::GetPlainSpaceTotal();

	if (nRainbowChainCount <= 0 || nRainbowChainLen <= 0 || startChain >= space || static_cast<uint64_t>(nRainbowChainCount)> space - startChain) {
		fprintf(stderr,
			"Invalid chain range: start=%llu count=%d space=%llu\n",
			static_cast<unsigned long long>(startChain),
			nRainbowChainCount,
			static_cast<unsigned long long>(space));

		return 1;
	}

	// Low priority
#ifdef _WIN32
	SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);
#else
	nice(19);
#endif

	// FileName
	char szFileName[256];
	int nameLen = snprintf(szFileName, sizeof(szFileName), "%s_%s#%d-%d_%d_%dx%d_%s.rt", sHashRoutineName.c_str(),
													  sCharsetName.c_str(),
													  nPlainLenMin,
													  nPlainLenMax,
													  nRainbowTableIndex,
													  nRainbowChainLen,
													  nRainbowChainCount,
													  sFileTitleSuffix.c_str());
	if (nameLen < 0 || static_cast<size_t>(nameLen) >= sizeof(szFileName)) {
		fprintf(stderr, "Filename too long\n");
		return 1;
	}
	if (startChainProvided)
	{
		// Insert the starting chain ID before the .rt extension
		string name = szFileName;

		name.insert(
			name.size() - 3,
			".start" + std::to_string(startChain)
		);

		if (name.size() >= sizeof(szFileName))
		{
			fprintf(stderr, "Filename too long\n");
			return 1;
		}

		strcpy(szFileName, name.c_str());
	}

	report.protect(szFileName);
	report.protect(std::string(szFileName) + ".integrity");
	report.protect(std::string(szFileName) + ".params");
	report.protect(std::string(szFileName) + ".coverage.bin");
	report.protect(std::string(szFileName) + ".hashed-coverage.bin");
	report.protect(std::string(szFileName) + ".argon2");
	report.protect(metrics.file);
	report.protect(std::string(szFileName)+".lock");
	mirage::FileLock tableLock(std::string(szFileName)+".lock");
	// The alphabet actually loaded is the identity that must survive a resume:
	// a charset.txt edited during generation must never certify a foreign table.
	const std::string loadedCharsetFp = CChainWalkContext::GetPlainCharsetFingerprint();
	FILE* file = fopen(szFileName, "r+b");
	if (!file && errno != ENOENT) {
		perror(szFileName);
		return 1;
	}
	if (!file && report.resume) throw std::runtime_error("no table to resume");
	std::unique_ptr<FILE, decltype(&fclose)> tableOwner(file,fclose);
	// Each writer call below commits a batch of whole records directly to the file.
	#ifdef _WIN32
	auto seekTable = _fseeki64;
	auto tellTable = _ftelli64;
#else
	auto seekTable = fseeko;
	auto tellTable = ftello;
#endif
	std::int64_t bytes = 0;
	if (file && (setvbuf(file, nullptr, _IONBF, 0) != 0 || seekTable(file, 0, SEEK_END) != 0 ||
	    (bytes = tellTable(file)) < 0 || bytes > std::int64_t(nRainbowChainCount) * 16)) {
		fprintf(stderr, "Cannot resume table with invalid size: %s\n", szFileName);
		tableOwner.reset();
		return 1;
	}
	const int existing = static_cast<int>(bytes / 16);
	const bool complete = existing == nRainbowChainCount;
	const bool sealed = std::filesystem::exists(std::string(szFileName) + ".integrity");
	if (!file && sealed) throw std::runtime_error("sealed table is missing");
	// The recorded range and alphabet are the table identity. Two invocations that
	// designate the same file (e.g. suffix "pilot.start3" vs --start-chain 3) must
	// either agree on the range or refuse explicitly.
	std::string paramsStart, paramsCharset;
	const bool haveParams = mirage::readParams(szFileName, paramsStart, paramsCharset);
	if (haveParams) {
		if (paramsStart != std::to_string(startChain))
			throw std::runtime_error("table " + std::string(szFileName) + " was generated for start-chain " +
			                         paramsStart + ", not " + std::to_string(startChain));
		if (paramsCharset != loadedCharsetFp)
			throw std::runtime_error("charset.txt changed since generation started; the table alphabet no "
			                         "longer matches the loaded charset");
	}
	if (complete && sealed) mirage::verifySeal(szFileName, report.resume, loadedCharsetFp);
	const bool replayComplete = report.resume && (!sealed ||
		(coverageEnabled && (!std::filesystem::exists(std::string(szFileName) + ".hashed-coverage.bin") ||
		                     !std::filesystem::exists(std::string(szFileName) + ".coverage.bin"))));
	if (coverageEnabled && existing > 0 && !report.resume)
		throw std::invalid_argument("existing table requires --resume for coverage");

	if (!complete || replayComplete) {
		const auto bitmapBytes = coverageEnabled ? space / 8 + (space % 8 != 0) : 0;
		if (bitmapBytes > SIZE_MAX) throw std::length_error("coverage exceeds addressable size");
		// During replay only one hash is active. During generation each worker can hold
		// an Argon2 matrix while both sets of worker bitmaps are resident.
		const int hashWorkers = std::max(int(existing > 0), std::min(threadCount, nRainbowChainCount - existing));
		const std::uint64_t hashBytes = profile && nRainbowChainLen > 1
			? std::uint64_t(profile->memoryKiB) * 1024 * hashWorkers : 0;
		report.requireMemory(hashBytes);
		if (report.memoryLimit &&
		    (bitmapBytes > (report.memoryLimit - hashBytes) / (2ULL * threadCount) ||
		     bitmapBytes > report.memoryLimit / (2ULL * (threadCount + 1))))
			throw std::runtime_error("hash and coverage working set exceeds --memory-limit");
	}
	if (profile) {
		if (mirage::samePath(metrics.file, std::string(szFileName) + ".argon2"))
			throw std::invalid_argument("Prometheus path conflicts with profile metadata");
		if (sealed) mirage::readProfile(szFileName, report);
		else mirage::recordProfile(szFileName, sHashRoutineName, *profile);
	}
	if (!file) {
		// Persist the identity before the first table write: the range and the
		// alphabet actually loaded, independently of the user-controlled suffix.
		mirage::writeParams(szFileName, startChain, loadedCharsetFp);
		file = fopen(szFileName, "w+bx");
		tableOwner.reset(file);
		if (!file || setvbuf(file, nullptr, _IONBF, 0) != 0) {
			perror(szFileName);
			return 1;
		}
	}
	report.workUnit = "hashes";
	report.counters = {{"chains_resumed",static_cast<uint64_t>(existing)},{"generation_threads_used",0},{"chains_started",0},{"chains_completed",0},
	                   {"chains_written",0},{"hashes",0},{"reductions",0}};
	std::unique_ptr<mirage::Telemetry> telemetry;
	{
		std::signal(SIGINT,requestStop);
		std::signal(SIGTERM,requestStop);
#ifdef SIGBREAK
		std::signal(SIGBREAK,requestStop);
#endif
	}
	if (!metrics.file.empty()) {
		try {
			if (!safeMetricsPath(metrics.file, szFileName))
				throw std::invalid_argument("metrics path conflicts with a generation file");
			telemetry = std::make_unique<mirage::Telemetry>(metrics, sHashRoutineName, threadCount,
			                                                nRainbowChainLen, nRainbowChainCount, existing);
		} catch (const std::exception& e) {
			fprintf(stderr, "Telemetry disabled: %s\n", e.what());
		}
	}

	auto saveCoverage = [&](std::uint64_t visits, std::uint64_t unique, std::uint64_t uniqueHashed) {
		const auto revisits = visits-unique;
		report.counters["positions_visited"] = visits;
		report.counters["unique_visited"] = unique;
		report.counters["unique_hashed"] = uniqueHashed;
		report.counters["revisits"] = revisits;
		report.measurements["visited_fraction"] = double(unique)/space;
		report.measurements["hashed_fraction"] = double(uniqueHashed)/space;
	};
	if (complete && !replayComplete)
	{
		// Ground truth of the generated range lives in the records themselves:
		// a forged suffix must not make a range-0 table pass as range 3.
		mirage::verifyStarts(szFileName, startChain, space);
		if (!haveParams) mirage::writeParams(szFileName, startChain, loadedCharsetFp);
		mirage::verifyRecords(szFileName,false,space);
		mirage::BitmapCounts counts;
		mirage::verifyBitmaps(szFileName,space,coverageEnabled ? &counts : nullptr);
		if (coverageEnabled) saveCoverage(std::uint64_t(nRainbowChainLen)*nRainbowChainCount,counts.visited,counts.hashed);
		printf("precomputation of this rainbow table already finished\n");
		tableOwner.reset();
		if (telemetry) telemetry->success();
		return 0;
	}
	if (existing > 0)
		printf("continuing from interrupted precomputation...\n");
	if (seekTable(file,std::int64_t(existing)*16,SEEK_SET) != 0) {
		perror(szFileName);
		tableOwner.reset();
		return 1;
	}

	// Generate rainbow table -  multithreaded

	struct ChainRecord {
		uint64 start;
		uint64 end;
	};
	static_assert(sizeof(ChainRecord) == 16, "legacy .rt record size");

	constexpr int BATCH_SIZE = 1024;

	std::unique_ptr<mirage::WorkerCounters[]> jsonWorkers;
	if (!telemetry) jsonWorkers.reset(new mirage::WorkerCounters[threadCount]);
	// One coverage bitmap per thread to avoid concurrent writes
	std::vector<std::unique_ptr<CoverageBitmap>> coverageMasks;
	std::vector<std::unique_ptr<CoverageBitmap>> hashedMasks;

	if (coverageEnabled)
	{
		for (int t = 0; t < threadCount; ++t)
		{
			coverageMasks.emplace_back(
				std::make_unique<CoverageBitmap>(space)
			);

			hashedMasks.emplace_back(
				std::make_unique<CoverageBitmap>(space)
			);
		}
	}

	// The checkpoint is the ordered prefix of complete legacy records. Validate the
	// deterministic start and endpoint before extending it or accepting its coverage.
	if (existing) {
		if (fseek(file,0,SEEK_SET)) throw std::runtime_error("cannot read checkpoint");
		// This re-walks existing x (chainLen-1) hashes; large Argon2id prefixes
		// need visible progress or the operator assumes a hang.
		printf("validating %d existing chains (resume checkpoint)...\n", existing);
		CChainWalkContext check;
		for (int i = 0; i < existing; ++i) {
			if (int sig = stopSignal.load(std::memory_order_relaxed)) return 128 + sig;
			if (i % 4096 == 0)
				printf("\rvalidating chain %d/%d", i, existing);
			ChainRecord record{};
			if (fread(&record,sizeof(record),1,file) != 1 ||
			    record.start != mirage::deterministicStart(startChain+i,mirage::generationSeed,space))
				throw std::runtime_error("invalid start in generation checkpoint");
			check.SetIndex(record.start);
			for (int pos = 0; pos < nRainbowChainLen-1; ++pos) {
				if (int sig = stopSignal.load(std::memory_order_relaxed)) return 128+sig;
				if (coverageEnabled) {
					coverageMasks[0]->mark(check.GetIndex());
					hashedMasks[0]->mark(check.GetIndex());
				}
				check.IndexToPlain();
				check.PlainToHash();
				check.HashToIndex(pos);
			}
			if (check.GetIndex() != record.end) throw std::runtime_error("invalid endpoint in generation checkpoint");
			if (coverageEnabled) coverageMasks[0]->mark(record.end);
			report.counters["resume_validation_hashes"] += nRainbowChainLen-1;
		}
		printf("\rvalidating chain %d/%d\n", existing, existing);
		if (seekTable(file,std::int64_t(existing)*16,SEEK_SET)) throw std::runtime_error("cannot seek to checkpoint");
		// The re-walk above reproduced every recorded endpoint with the loaded
		// charset, so the identity can now be persisted for future resumes.
		if (!haveParams) mirage::writeParams(szFileName, startChain, loadedCharsetFp);
	}

	printf("generating with %d threads...\n", threadCount);

	auto t0 = std::chrono::steady_clock::now();

	for (int base = existing;
		base < nRainbowChainCount;
		base += BATCH_SIZE)
	{
		const int count = std::min(
			BATCH_SIZE, nRainbowChainCount - base
		);

		std::vector<ChainRecord> records(count);
		std::vector<unsigned char> ready(count);
		std::atomic<int> next{ 0 };

		auto worker = [&](int tid){
			auto* counters = telemetry ? telemetry->worker(tid) : jsonWorkers ? &jsonWorkers[tid] : nullptr;
			CChainWalkContext cwc(counters);

			while (true) {
				int slot = next.fetch_add(1);

				if (slot >= count || stopSignal.load(std::memory_order_relaxed))
					break;
				if (counters) counters->started.add();

				const uint64_t chainId = startChain + static_cast<uint64_t>(base) + slot;

				const uint64_t start = mirage::deterministicStart(
					chainId,
					mirage::generationSeed,
					CChainWalkContext::GetPlainSpaceTotal()
				);

				cwc.SetIndex(start);
				records[slot].start = start;

				for (int pos = 0;
					pos < nRainbowChainLen - 1;
					++pos)
				{
					if (stopSignal.load(std::memory_order_relaxed)) return;
					// Record the current candidate before hashing
					if (coverageEnabled)
					{
						coverageMasks[tid]->mark(cwc.GetIndex());
                                            hashedMasks[tid]->mark(cwc.GetIndex());
					}

					cwc.IndexToPlain();
					cwc.PlainToHash();
					cwc.HashToIndex(pos);
				}

				// Record the final chain endpoint
				if (coverageEnabled)
				{
					coverageMasks[tid]->mark(cwc.GetIndex());
				}

				records[slot].end = cwc.GetIndex();
				ready[slot] = 1;
				if (counters) counters->completed.add();
			}
			};

		std::exception_ptr failure;
		try { mirage::runWorkers(threadCount,worker); }
		catch (...) { failure = std::current_exception(); }
		{
			uint64_t hashes = 0, reductions = 0, started = 0, finished = 0;
			unsigned occupied = 0;
			for (int t = 0; t < threadCount; ++t) {
				auto* w = telemetry ? telemetry->worker(t) : &jsonWorkers[t];
				hashes += w->hashes.read();
				reductions += w->reductions.read();
				const auto assigned = w->started.read();
				started += assigned;
				if (assigned != 0) ++occupied;
				finished += w->completed.read();
			}
			report.counters["generation_threads_used"] = occupied;
			report.workCount = report.counters["hashes"] = hashes;
			report.counters["reductions"] = reductions;
			report.counters["chains_started"] = started;
			report.counters["chains_completed"] = finished;
		}
		if (failure) std::rethrow_exception(failure);
		// Resumption uses a contiguous prefix. Finished slots after a hole must be recomputed.
		const size_t prefix = std::find(ready.begin(), ready.end(), 0) - ready.begin();
		// A short fwrite with EINTR (e.g. SIGINT while stopping) must not be
		// reported as a corrupt table write.
		size_t committed = 0;
		while (committed < prefix) {
			size_t chunk = fwrite(reinterpret_cast<const char*>(records.data()) + committed * sizeof(ChainRecord),
			                      sizeof(ChainRecord), prefix - committed, file);
			committed += chunk;
			if (chunk == 0) {
				if (errno == EINTR) { clearerr(file); continue; }
				break;
			}
		}
		report.counters["chains_written"] += committed;
		if (telemetry) telemetry->wrote(static_cast<unsigned>(committed));
		if (committed != prefix || ferror(file)) {
			if (errno != EINTR) perror("table write");
			tableOwner.reset();
			return 1;
		}
		if (int sig = stopSignal.load(std::memory_order_relaxed)) {
			tableOwner.reset();
			return 128 + sig;
		}

		int completed = base + count;

		auto elapsed = std::chrono::duration<double>(
			std::chrono::steady_clock::now() - t0
		).count();

		printf(
			"\r%d/%d chains | %.2f chains/s",
			completed,
			nRainbowChainCount,
			(completed - existing)
			/ std::max(elapsed, 1e-9)
		);

		fflush(stdout);
	}

	printf("\n");

	if (fclose(tableOwner.release()) != 0) { perror("table close"); return 1; }
	if (int sig = stopSignal.load(std::memory_order_relaxed)) return 128 + sig;
	if (sealed && !complete) mirage::verifySeal(szFileName, false, loadedCharsetFp);
	// Compute and save coverage statistics
	if (coverageEnabled)
	{
		// Create the final bitmap
		CoverageBitmap globalCoverage(space);

		// Merge all thread bitmaps
		for (const auto& mask : coverageMasks)
		{
			globalCoverage.merge(*mask);
		}

		// Count distinct candidates
		const uint64_t unique = globalCoverage.count();

		CoverageBitmap globalHashed(space);
		for (const auto& mask : hashedMasks)
			globalHashed.merge(*mask);

		const uint64_t uniqueHashed = globalHashed.count();
		if (uniqueHashed > unique) throw std::runtime_error("invalid hashed coverage count");

		// Total visited positions, including revisits
		const uint64_t visits =
			static_cast<uint64_t>(nRainbowChainCount) *
			static_cast<uint64_t>(nRainbowChainLen);

		const uint64_t revisits = visits - unique;
		saveCoverage(visits,unique,uniqueHashed);

		mirage::publishCoverage(szFileName, globalCoverage.bytes(), globalHashed.bytes(), sealed);

                printf("Unique hashed candidates : %llu\n",
                    static_cast<unsigned long long>(uniqueHashed));

                printf("Hashed coverage : %.6f%%\n",
                    100.0 * static_cast<double>(uniqueHashed) /
                    static_cast<double>(space));

		printf("Total positions : %llu\n",
			static_cast<unsigned long long>(visits));

		printf("Unique candidates : %llu\n",
			static_cast<unsigned long long>(unique));

		printf("Revisits : %llu\n",
			static_cast<unsigned long long>(revisits));

		printf("Coverage : %.6f%%\n",
			100.0 * static_cast<double>(unique) /
			static_cast<double>(space));
	}

	if (int sig = stopSignal.load(std::memory_order_relaxed)) return 128 + sig;
	mirage::verifyBitmaps(szFileName,space);
	mirage::sealTable(szFileName, startChain, loadedCharsetFp);
	if (telemetry) telemetry->success();
	return 0;
}

int main(int argc, char** argv) { return mirage::runTool("rtgen",argc,argv,generate); }
