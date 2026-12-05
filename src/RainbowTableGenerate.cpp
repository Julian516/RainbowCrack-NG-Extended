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
#include "Argon2idProfile.h"
#include "Telemetry.h"

#include <cstring>
#include <charconv>
#include <algorithm>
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

bool safeMetricsPath(const std::string& path, const std::string& table) {
	namespace fs = std::filesystem;
	auto output = fs::weakly_canonical(fs::absolute(path));
	if (fs::exists(output) && !fs::is_regular_file(output)) return false;
	for (const std::string& name : {table, table + ".coverage.bin", table + ".hashed-coverage.bin", std::string("charset.txt")}) {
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
	printf("-bench [repetitions]: time hashes and chain steps (default 25 per phase for Argon2id)\n");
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

bool Bench(string sHashRoutineName, string sCharsetName, int nPlainLenMin, int nPlainLenMax, int nRainbowTableIndex, int nLoop)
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
	const int ratePrecision = sHashRoutineName == mirage::campaignRoutine ? 3 : 0;

	// Bench hash
	{
		CChainWalkContext cwc;
		cwc.GenerateRandomIndex();
		cwc.IndexToPlain();

		const auto start = Clock::now();
		for (int i = 0; i < nLoop; i++)
			cwc.PlainToHash();
		const std::chrono::duration<double> elapsed = Clock::now() - start;
		printf("%s hash speed: %.*f / s\n", sHashRoutineName.c_str(), ratePrecision, nLoop / elapsed.count());
	}

	// Bench step
	{
		CChainWalkContext cwc;
		cwc.GenerateRandomIndex();

		const auto start = Clock::now();
		for (int i = 0; i < nLoop; i++)
		{
			cwc.IndexToPlain();
			cwc.PlainToHash();
			cwc.HashToIndex(i);
		}
		const std::chrono::duration<double> elapsed = Clock::now() - start;
		printf("%s step speed: %.*f / s\n", sHashRoutineName.c_str(), ratePrecision, nLoop / elapsed.count());
	}
	return true;
}

static uint64_t deterministicStart(
	uint64_t chainId,
	uint64_t seed,
	uint64_t space
) {
	if (space == 0 || chainId >= space)
		throw std::out_of_range("Invalid chain index");

	uint64_t offset = seed % space;
	uint64_t stride = (seed % (space - 1)) + 1;

	while (std::gcd(stride, space) != 1) {
		stride = stride % (space - 1) + 1;
	}

	return static_cast<uint64_t>(
		(static_cast<__uint128_t>(chainId) * stride
			+ offset) % space
		);
}



int main(int argc, char* argv[])
{
	if (argc >= 7 && strcmp(argv[6], "-bench") == 0)
	{
		const bool isArgon2id = strcmp(argv[1], "argon2idm4t2p1") == 0 ||
		                        strcmp(argv[1], mirage::campaignRoutine) == 0;
		int repetitions = isArgon2id ? 25 : 2500000;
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
		return Bench(argv[1], argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), repetitions) ? 0 : 1;
	}

	// Validate mandatory arguments
	if (argc < 9)
	{
		Usage();
		return 1;
	}

	// Optional arguments
	int threadCount = 1;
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
		else if (option == "--threads")
		{
			if (i + 1 >= argc)
			{
				fprintf(stderr, "Missing value for --threads\n");
				return 1;
			}

			errno = 0;
			char* end = nullptr;
			long value = strtol(argv[++i], &end, 10);

			if (errno || end == argv[i] || *end != '\0'
				|| value < 1 || value > 64)
			{
				fprintf(stderr, "Invalid thread count\n");
				return 1;
			}

			threadCount = static_cast<int>(value);
		}
		else if (option == "--start-chain")
		{
			if (i + 1 >= argc)
			{
				fprintf(stderr, "Missing value for --start-chain\n");
				return 1;
			}

			const char* input = argv[++i];

			if (input[0] == '-')
			{
				fprintf(stderr, "Invalid start-chain\n");
				return 1;
			}

			errno = 0;
			char* end = nullptr;

			unsigned long long value = strtoull(input, &end, 10);

			if (errno || end == input || *end != '\0')
			{
				fprintf(stderr, "Invalid start-chain\n");
				return 1;
			}

			startChain = static_cast<uint64_t>(value);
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
	int nPlainLenMin         = atoi(argv[3]);
	int nPlainLenMax         = atoi(argv[4]);
	int nRainbowTableIndex   = atoi(argv[5]);

	int nRainbowChainLen     = atoi(argv[6]);
	int nRainbowChainCount   = atoi(argv[7]);
	string sFileTitleSuffix  = argv[8];

	// nRainbowChainCount check
	if (nRainbowChainCount >= 134217728)
	{
		printf("this will generate a table larger than 2GB, which is not supported\n");
		printf("please use a smaller rainbow_chain_count(less than 134217728)\n");
		return 0;
	}

	// Setup CChainWalkContext
	if (!CChainWalkContext::SetHashRoutine(sHashRoutineName))
	{
		fprintf(stderr, "hash routine %s not supported\n", sHashRoutineName.c_str());
		return 1;
	}
	if (!CChainWalkContext::SetPlainCharset(sCharsetName, nPlainLenMin, nPlainLenMax))
		return 0;
	if (!CChainWalkContext::SetRainbowTableIndex(nRainbowTableIndex))
	{
		printf("invalid rainbow table index %d\n", nRainbowTableIndex);
		return 0;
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

	// Open file
	FILE* file = fopen(szFileName, "r+b");
	if (!file && errno == ENOENT) file = fopen(szFileName, "w+bx");
	if (file == NULL)
	{
		perror(szFileName);
		return 1;
	}

	// Each writer call below commits a batch of whole records directly to the file.
	long bytes;
	if (setvbuf(file, nullptr, _IONBF, 0) != 0 || fseek(file, 0, SEEK_END) != 0 ||
	    (bytes = ftell(file)) < 0 || bytes > static_cast<long>(nRainbowChainCount) * 16) {
		fprintf(stderr, "Cannot resume table with invalid size: %s\n", szFileName);
		fclose(file);
		return 1;
	}
	const int existing = static_cast<int>(bytes / 16);
	std::unique_ptr<mirage::Telemetry> telemetry;
	if (!metrics.file.empty()) {
		try {
			if (!safeMetricsPath(metrics.file, szFileName))
				throw std::invalid_argument("metrics path conflicts with a generation file");
			std::signal(SIGINT, requestStop);
			std::signal(SIGTERM, requestStop);
#ifdef SIGBREAK
			std::signal(SIGBREAK, requestStop);
#endif
			telemetry = std::make_unique<mirage::Telemetry>(metrics, sHashRoutineName, threadCount,
			                                                nRainbowChainLen, nRainbowChainCount, existing);
		} catch (const std::exception& e) {
			fprintf(stderr, "Telemetry disabled: %s\n", e.what());
		}
	}

	// Coverage must start from an empty rainbow table
	if (coverageEnabled && existing > 0)
	{
		fprintf(stderr,
			"Error: --coverage requires an empty table.\n"
			"Use a new file suffix to start a fresh generation.\n");

		fclose(file);
		return 1;
	}

	if (existing == nRainbowChainCount)
	{
		printf("precomputation of this rainbow table already finished\n");
		fclose(file);
		if (telemetry) telemetry->success();
		return 0;
	}
	if (existing > 0)
		printf("continuing from interrupted precomputation...\n");
	if (fseek(file, existing * 16L, SEEK_SET) != 0) {
		perror(szFileName);
		fclose(file);
		return 1;
	}

	// Generate rainbow table -  multithreaded

	struct ChainRecord {
		uint64 start;
		uint64 end;
	};
	static_assert(sizeof(ChainRecord) == 16, "legacy .rt record size");

	constexpr int BATCH_SIZE = 1024;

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
			auto* counters = telemetry ? telemetry->worker(tid) : nullptr;
			CChainWalkContext cwc(counters);

			while (true) {
				int slot = next.fetch_add(1);

				if (slot >= count || stopSignal.load(std::memory_order_relaxed))
					break;
				if (counters) counters->started.add();

				constexpr uint64_t SEED = 20261118ULL;

				const uint64_t chainId = startChain + static_cast<uint64_t>(base) + slot;

				const uint64_t start = deterministicStart(
					chainId,
					SEED,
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

		std::vector<std::thread> threads;
		threads.reserve(threadCount);

		try {
			for (int t = 0; t < threadCount; ++t)
				threads.emplace_back(worker,t);
		} catch (const std::system_error& e) {
			fprintf(stderr, "Cannot start worker: %s\n", e.what());
			for (auto& t : threads) t.join();
			fclose(file);
			return 1;
		}

		for (auto& t : threads)
			t.join();

		// Resumption uses a contiguous prefix. Finished slots after a hole must be recomputed.
		const size_t prefix = std::find(ready.begin(), ready.end(), 0) - ready.begin();
		const size_t committed = fwrite(records.data(), sizeof(ChainRecord), prefix, file);
		if (telemetry) telemetry->wrote(static_cast<unsigned>(committed));
		if (committed != prefix || ferror(file)) {
			perror("table write");
			fclose(file);
			return 1;
		}
		if (int sig = stopSignal.load(std::memory_order_relaxed)) {
			fclose(file);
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

                if (uniqueHashed > unique) {
                    fprintf(stderr, "Invalid hashed coverage count\n");
                    fclose(file);
                    return 1;
                }

		// Total visited positions, including revisits
		const uint64_t visits =
			static_cast<uint64_t>(nRainbowChainCount) *
			static_cast<uint64_t>(nRainbowChainLen);

		const uint64_t revisits = visits - unique;

		// Save the bitmap alongside the rainbow table
		const std::string coveragePath =
			std::string(szFileName) + ".coverage.bin";

		if (!globalCoverage.save(coveragePath))
		{
			fprintf(stderr, "Failed to save coverage bitmap\n");
			fclose(file);
			return 1;
		}

		// Display statistics

                const std::string hashedPath =
                    std::string(szFileName) + ".hashed-coverage.bin";

                if (!globalHashed.save(hashedPath)) {
                    fprintf(stderr, "Failed to save hashed coverage bitmap\n");
                    fclose(file);
                    return 1;
                }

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

	// Close
	if (fclose(file) != 0) { perror("table close"); return 1; }
	if (int sig = stopSignal.load(std::memory_order_relaxed)) return 128 + sig;
	if (telemetry) telemetry->success();
	return 0;
}
