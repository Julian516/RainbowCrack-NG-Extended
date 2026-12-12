/*
   RainbowCrack - a general propose implementation of Philippe Oechslin's faster time-memory trade-off technique.

   Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
*/

#ifdef _WIN32
	#pragma warning(disable : 4786)
#endif

#include "CrackEngine.h"
#include "TableProfile.h"
#include "Workers.h"
#include "Corpus.h"
#include "TableValidation.h"
#include "Telemetry.h"
#include <charconv>
#include <cinttypes>
#include <csignal>

#ifdef _WIN32
	#include <io.h>
#else
	#include <sys/types.h>
	#include <sys/stat.h>
	#include <unistd.h>
#endif

#include <cstring>
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <openssl/md4.h>
#ifdef _WIN32
	#pragma comment(lib, "libeay32.lib")
#endif

//////////////////////////////////////////////////////////////////////

#ifdef _WIN32
void GetTableList(string sWildCharPathName, vector<string>& vPathName)
{	vPathName.clear();

	string sPath;
	int n = sWildCharPathName.find_last_of("/\\\\");
	if (n != -1)
		sPath = sWildCharPathName.substr(0, n + 1);

	_finddata_t fd;
	intptr_t handle = _findfirst(sWildCharPathName.c_str(), &fd);
	if (handle != -1)
	{
		do
		{
			string sName = fd.name;
			if (sName != "." && sName != ".." && !(fd.attrib & _A_SUBDIR))
			{
				string sPathName = sPath + sName;
				vPathName.push_back(sPathName);
			}
		} while (_findnext(handle, &fd) == 0);

		_findclose(handle);
	}
}
#else
void GetTableList(int argc, char* argv[], vector<string>& vPathName)
{
	vPathName.clear();

	int i;
	for (i = 1; i <= argc - 3; i++)
	{
		string sPathName = argv[i];

		struct stat buf;
		if (lstat(sPathName.c_str(), &buf) == 0)
		{
			if (S_ISREG(buf.st_mode))
				vPathName.push_back(sPathName);
		}
	}
}
#endif

// Cooperative stop for long lookups: workers poll CCrackEngine::StopSignal().
void requestStop(int signal) { CCrackEngine::RequestStop(signal); }
void installStopHandlers()
{
	std::signal(SIGINT, requestStop);
	std::signal(SIGTERM, requestStop);
#ifdef SIGBREAK
	std::signal(SIGBREAK, requestStop);
#endif
}

bool NormalizeHash(string& sHash)
{
	string sNormalizedHash = sHash;

	if (   sNormalizedHash.size() % 2 != 0
		|| sNormalizedHash.size() < MIN_HASH_LEN * 2
		|| sNormalizedHash.size() > MAX_HASH_LEN * 2)
		return false;

	// Make lower
	int i;
	for (i = 0; i < sNormalizedHash.size(); i++)
	{
		if (sNormalizedHash[i] >= 'A' && sNormalizedHash[i] <= 'F')
			sNormalizedHash[i] = sNormalizedHash[i] - 'A' + 'a';
	}

	// Character check
	for (i = 0; i < sNormalizedHash.size(); i++)
	{
		if (   (sNormalizedHash[i] < 'a' || sNormalizedHash[i] > 'f')
			&& (sNormalizedHash[i] < '0' || sNormalizedHash[i] > '9'))
			return false;
	}

	sHash = sNormalizedHash;
	return true;
}

void LoadLMHashFromPwdumpFile(string sPathName, vector<string>& vUserName, vector<string>& vLMHash, vector<string>& vNTLMHash)
{
	vector<string> vLine;
	if (ReadLinesFromFile(sPathName, vLine))
	{
		int i;
		for (i = 0; i < vLine.size(); i++)
		{
			vector<string> vPart;
			if (!SeperateString(vLine[i], "::::", vPart) || vPart[2].size() != 32 || vPart[3].size() != 32 ||
			    !NormalizeHash(vPart[2]) || !NormalizeHash(vPart[3]))
				throw std::invalid_argument("invalid pwdump record at row "+std::to_string(i+1));
			vUserName.push_back(vPart[0]);
			vLMHash.push_back(vPart[2]);
			vNTLMHash.push_back(vPart[3]);
		}
	}
	else
		throw std::runtime_error("cannot open "+sPathName);
}

bool NTLMPasswordSeek(unsigned char* pLMPassword, int nLMPasswordLen, int nLMPasswordNext,
		unsigned char* pNTLMHash, string& sNTLMPassword)
{
	if (nLMPasswordNext == nLMPasswordLen)
	{
		unsigned char md[16];
		MD4(pLMPassword, nLMPasswordLen * 2, md);
		if (memcmp(md, pNTLMHash, 16) == 0)
		{
			sNTLMPassword = "";
			int i;
			for (i = 0; i < nLMPasswordLen; i++)
				sNTLMPassword += char(pLMPassword[i * 2]);
			return true;
		}
		else
			return false;
	}

	if (NTLMPasswordSeek(pLMPassword, nLMPasswordLen, nLMPasswordNext + 1, pNTLMHash, sNTLMPassword))
		return true;

	if (   pLMPassword[nLMPasswordNext * 2] >= 'A'
		&& pLMPassword[nLMPasswordNext * 2] <= 'Z')
	{
		pLMPassword[nLMPasswordNext * 2] = pLMPassword[nLMPasswordNext * 2] - 'A' + 'a';
		if (NTLMPasswordSeek(pLMPassword, nLMPasswordLen, nLMPasswordNext + 1, pNTLMHash, sNTLMPassword))
			return true;
		pLMPassword[nLMPasswordNext * 2] = pLMPassword[nLMPasswordNext * 2] - 'a' + 'A';
	}

	return false;
}

bool LMPasswordCorrectCase(string sLMPassword, unsigned char* pNTLMHash, string& sNTLMPassword)
{
	if (sLMPassword.size() == 0)
	{
		sNTLMPassword = "";
		return true;
	}

	unsigned char* pLMPassword = new unsigned char[sLMPassword.size() * 2];
	int i;
	for (i = 0; i < sLMPassword.size(); i++)
	{
		pLMPassword[i * 2    ] = sLMPassword[i];
		pLMPassword[i * 2 + 1] = 0x00;
	}
	bool fRet = NTLMPasswordSeek(pLMPassword, sLMPassword.size(), 0, pNTLMHash, sNTLMPassword);
	delete[] pLMPassword;

	return fRet;
}

static void PrintStatistics(CCrackEngine& ce, CHashSet& hs, mirage::RunMetrics& report, mirage::Telemetry* telemetry)
{
	auto& peak = report.measurements["peak_lookup_workers_used"];
	peak = std::max(peak, static_cast<double>(ce.peakLookupWorkers()));
	report.counters["targets_total"] += hs.GetStatHashTotal();
	report.counters["targets_found"] += hs.GetStatHashFound();
	report.counters["candidate_walk_hashes"] += ce.GetStatTotalChainWalkStep();
	report.counters["alarm_verification_hashes"] += ce.alarmHashes();
	report.counters["false_alarms"] += ce.GetStatTotalFalseAlarm();
	report.counters["false_alarm_hashes"] += ce.GetStatTotalChainWalkStepDueToFalseAlarm();
	report.counters["table_validation_hashes"] += ce.tableValidationHashes();
	report.workUnit = "lookup_hashes";
	report.counters["lookup_hashes_total"] += ce.GetStatTotalChainWalkStep() + ce.alarmHashes();
	report.workCount = report.counters["lookup_hashes_total"];
	if (telemetry) {
		telemetry->setCounter("lookup_hashes_total", report.counters["lookup_hashes_total"]);
		telemetry->setCounter("targets_total", report.counters["targets_total"]);
		telemetry->setCounter("targets_found_total", report.counters["targets_found"]);
		telemetry->setCounter("false_alarms_total", report.counters["false_alarms"]);
		telemetry->setCounter("candidate_walk_hashes_total", report.counters["candidate_walk_hashes"]);
		telemetry->setCounter("alarm_verification_hashes_total", report.counters["alarm_verification_hashes"]);
		telemetry->setCounter("table_validation_hashes_total", report.counters["table_validation_hashes"]);
	}
	printf("statistics\n");
	printf("-------------------------------------------------------\n");
	printf("plaintext found:          %" PRIu64 " of %" PRIu64 " (%.2f%%)\n", hs.GetStatHashFound(),
															hs.GetStatHashTotal(),
															100.0f * hs.GetStatHashFound() / hs.GetStatHashTotal());
	printf("total disk access time:   %.2f s\n", ce.GetStatTotalDiskAccessTime());
	printf("total cryptanalysis time: %.2f s\n", ce.GetStatTotalCryptanalysisTime());
	printf("total chain walk step:    %" PRIu64 "\n",     ce.GetStatTotalChainWalkStep());
	printf("total false alarm:        %" PRIu64 "\n",     ce.GetStatTotalFalseAlarm());
	printf("total chain walk step due to false alarm: %" PRIu64 "\n", ce.GetStatTotalChainWalkStepDueToFalseAlarm());
	printf("\n");
}

// Each batch has its own engine. Reference rows are checked in their original order.
static int evaluateCorpus(const vector<string>& tables, const string& path,
                          std::optional<mirage::Argon2idProfile> profile, mirage::RunMetrics& run,
                          mirage::Telemetry* telemetry)
{
	using Clock = std::chrono::steady_clock;
	return mirage::readCorpus(path, tables, run, [&](const vector<string>& plains) {
		const auto start = Clock::now();
		const int used = std::min<int>(run.threads,static_cast<int>(plains.size()));
		if (profile) run.requireMemory(std::uint64_t(profile->memoryKiB)*1024*used);
		std::vector<string> hashes(plains.size());
		mirage::runWorkers(used,[&](int tid) {
			for (size_t i = tid; i < plains.size(); i += used) {
				if (profile) {
					std::array<unsigned char,mirage::digestBytes> digest;
					auto rc = profile->hash(plains[i].data(),plains[i].size(),digest.data());
					if (rc != ARGON2_OK) throw std::runtime_error(argon2_error_message(rc));
					hashes[i] = HexToStr(digest.data(),digest.size());
				} else {
					mirage::Digest digest;
					digest.add(plains[i].data(),plains[i].size());
					hashes[i] = digest.hex();
				}
			}
		});
		run.counters["reference_hashes"] += plains.size();
		if (telemetry) telemetry->setCounter("reference_hashes_total", run.counters["reference_hashes"]);
		run.counters["reference_threads_used"] = std::max<std::uint64_t>(used,run.counters["reference_threads_used"]);
		CHashSet targets;
		for (const auto& hash : hashes) targets.AddHash(hash);
		CCrackEngine engine(run.memoryLimit, run.threads);
		const auto lookup = Clock::now();
		run.measurements["preparation_seconds"] += std::chrono::duration<double>(lookup-start).count();
		const bool ok = engine.Run(tables,targets);
		PrintStatistics(engine,targets,run,telemetry);
		if (telemetry) {
			telemetry->setCounter("rows_processed_total", run.counters["rows_processed"]);
			telemetry->setCounter("rows_committed_total", run.counters["rows_committed_total"]);
			telemetry->setGauge("rows_resumed", run.counters["rows_resumed"]);
		}
		if (!ok) throw std::runtime_error("reference table lookup failed");
		if (CCrackEngine::StopSignal() != 0)
			throw std::runtime_error("interrupted by signal");
		vector<unsigned char> matches(plains.size());
		for (size_t i = 0; i < plains.size(); ++i) {
			string display, bytes;
			if (!targets.GetPlain(hashes[i],display,bytes)) continue;
			if (bytes != HexToStr(reinterpret_cast<const unsigned char*>(plains[i].data()),static_cast<int>(plains[i].size())))
				throw std::runtime_error("recovered bytes differ from reference");
			matches[i] = 1;
		}
		run.measurements["lookup_seconds"] += std::chrono::duration<double>(Clock::now()-lookup).count();
		run.workUnit = "corpus_rows";
		return matches;
	});
}

void Usage()
{
	Logo();

	printf("usage: rcrack rainbow_table_pathname -h hash\n");
	printf("       rcrack rainbow_table_pathname -l hash_list_file\n");
	printf("       rcrack rainbow_table_pathname -f pwdump_file\n");
	printf("       rcrack reference_table_pathname --test-plains plaintext_file\n");
	printf("       rcrack --check-corpus plaintext_file\n");
	printf("options: --metrics-json PATH --metrics-file PATH --metrics-interval N --memory-limit MiB\n");
	printf("--test-plains: --threads N for reference hashing and table lookup (default 1), --argon2-{m,t,p} for profile checks\n");
	printf("-h, -l, -f and --check-corpus use one thread.\n");
	printf("rainbow_table_pathname: pathname of the rainbow table(s), wildchar(*, ?) supported\n");
	printf("-h hash:                use raw hash as input\n");
	printf("-l hash_list_file:      use hash list file as input, each hash in a line\n");
	printf("-f pwdump_file:         use pwdump file as input, this will handle lanmanager hash only\n");
	printf("\n");
	printf("example: rcrack *.rt -h 5d41402abc4b2a76b9719d911017c592\n");
	printf("         rcrack *.rt -l hash.txt\n");
	printf("         rcrack *.rt -f hash.txt\n");
}

static int lookup(int argc, char* argv[], mirage::RunMetrics& report)
{
	CCrackEngine::ClearStop();
	installStopHandlers();
	mirage::MetricsOptions metrics;
	metrics.chains = false;
	std::vector<char*> args{argv[0]};
	for (int i = 1; i < argc; ++i) {
		const std::string_view option = argv[i];
		if (option == "--metrics-file") {
			if (++i == argc || !*argv[i] || std::string_view(argv[i]).substr(0,2) == "--")
				throw std::invalid_argument("--metrics-file needs a path");
			metrics.file = argv[i];
		} else if (option == "--metrics-interval") {
			if (++i == argc) throw std::invalid_argument("--metrics-interval needs seconds");
			const char* end = argv[i] + std::strlen(argv[i]);
			auto parsed = std::from_chars(argv[i], end, metrics.interval);
			if (parsed.ec != std::errc{} || parsed.ptr != end || metrics.interval < 1)
				throw std::invalid_argument("--metrics-interval needs a positive integer in seconds");
		} else {
			args.push_back(argv[i]);
		}
	}
	argc = int(args.size());
	argv = args.data();
	if (argc == 3 && string(argv[1]) == "--check-corpus") {
		if (report.threads != 1)
			throw std::invalid_argument("--check-corpus uses a single reader");
		if (report.argonMemory || report.argonPasses || report.argonLanes)
			throw std::invalid_argument("--check-corpus does not take Argon2id parameters");
		report.parameters["input_mode"] = "check-corpus";
		std::unique_ptr<mirage::Telemetry> telemetry;
		if (!metrics.file.empty()) {
			telemetry = std::make_unique<mirage::Telemetry>(metrics, "corpus", report.threads, 0, 0, 0);
			telemetry->setCounter("rows_processed_total", 0);
			telemetry->setCounter("rows_committed_total", 0);
		}
		const int code = mirage::readCorpus(argv[2],{},report);
		if (telemetry) {
			telemetry->setCounter("rows_processed_total", report.counters["rows_processed"]);
			telemetry->setCounter("rows_committed_total", report.counters["rows_committed_total"]);
			if (code == 0) telemetry->success();
		}
		return code;
	}
#ifdef _WIN32
	if (argc != 4)
	{
		Usage();
		return 1;
	}
	string sWildCharPathName = argv[1];
	string sInputType        = argv[2];
	string sInput            = argv[3];

	// vPathName
	vector<string> vPathName;
	GetTableList(sWildCharPathName, vPathName);
#else
	if (argc < 4)
	{
		Usage();
		return 1;
	}
	string sInputType        = argv[argc - 2];
	string sInput            = argv[argc - 1];

	// vPathName
	vector<string> vPathName;
	GetTableList(argc, argv, vPathName);
	if (vPathName.size() != static_cast<size_t>(argc - 3)) {
		fprintf(stderr, "a requested campaign table is missing or is not a regular file\n");
		return 1;
	}
#endif
	if (vPathName.empty()) { fprintf(stderr,"no rainbow table found\n"); return 1; }
	report.protect("charset.txt");
	if (sInputType != "-h") report.protect(sInput);
	report.parameters["input_mode"] = sInputType;
	report.counters["tables_requested"] = vPathName.size();
	const bool corpusMode = sInputType == "--test-plains";
	if (!corpusMode && (report.resume || !report.resultsPath.empty() || report.batchSpecified))
		throw std::invalid_argument("batch output and resume require a reference corpus");
	if (!corpusMode && report.threads != 1) throw std::invalid_argument("--threads > 1 is supported for reference corpus validation");
	report.parameters["lookup_threads"] = std::to_string(report.threads);
	report.measurements["peak_lookup_workers_used"] = 0;
	std::optional<mirage::Argon2idProfile> corpusProfile;
	for (const auto& path : vPathName) {
		report.protect(path);
		for (auto ext : {".argon2",".integrity",".coverage.bin",".hashed-coverage.bin"}) report.protect(path + ext);
		auto profile = mirage::readProfile(path,report);
		const auto name = std::filesystem::path(path).filename().string();
		const auto algorithm = name.substr(0,name.find('_'));
		auto& label = report.parameters["algorithm"];
		if (label.empty()) label = algorithm;
		else if (label != algorithm) label = "mixed";
		if (!corpusMode && (algorithm == mirage::customRoutine || algorithm == mirage::campaignRoutine))
			throw std::invalid_argument("use the original test corpus with --test-plains");
		if (corpusMode) {
			if (label == "mixed")
				throw std::invalid_argument("test corpus tables must use one algorithm");
			if (!profile && algorithm != "sha256")
				throw std::invalid_argument("unknown test corpus table algorithm: " + algorithm);
			if (corpusProfile && (!profile || !(*corpusProfile == *profile)))
				throw std::invalid_argument("test corpus tables must use the same Argon2id profile");
			corpusProfile = profile;
			if (algorithm == mirage::customRoutine) mirage::configuredProfile = profile;
		}
		mirage::validateTable(path,true,report);
	}
	if (corpusMode) {
		if (corpusProfile) mirage::describeProfile(report,*corpusProfile);
	}
	std::unique_ptr<mirage::Telemetry> telemetry;
	if (!metrics.file.empty()) {
		const auto algo = report.parameters["algorithm"].empty()
			? std::string("unknown") : report.parameters["algorithm"];
		telemetry = std::make_unique<mirage::Telemetry>(metrics, algo, report.threads, 0, 0, 0);
		telemetry->setCounter("lookup_hashes_total", 0);
		telemetry->setCounter("targets_total", 0);
		telemetry->setCounter("targets_found_total", 0);
		telemetry->setCounter("false_alarms_total", 0);
		telemetry->setCounter("candidate_walk_hashes_total", 0);
		telemetry->setCounter("alarm_verification_hashes_total", 0);
		telemetry->setCounter("table_validation_hashes_total", 0);
		telemetry->setCounter("reference_hashes_total", 0);
		telemetry->setCounter("rows_processed_total", 0);
		telemetry->setCounter("rows_committed_total", 0);
		telemetry->setGauge("rows_resumed", 0);
	}
	if (corpusMode) {
		const int code = evaluateCorpus(vPathName,sInput,corpusProfile,report,telemetry.get());
		if (telemetry && code == 0) telemetry->success();
		return code;
	}
	// fCrackerType, vHash, vUserName, vLMHash
	bool fCrackerType;			// true: hash cracker, false: lm cracker
	vector<string> vHash;		// hash cracker
	vector<string> vUserName;	// lm cracker
	vector<string> vLMHash;		// lm cracker
	vector<string> vNTLMHash;	// lm cracker
	if (sInputType == "-h")
	{
		fCrackerType = true;

		string sHash = sInput;
		if (NormalizeHash(sHash))
			vHash.push_back(sHash);
		else
			throw std::invalid_argument("invalid hexadecimal hash");
	}
	else if (sInputType == "-l")
	{
		fCrackerType = true;

		string sPathName = sInput;
		vector<string> vLine;
		if (ReadLinesFromFile(sPathName, vLine))
		{
			int i;
			for (i = 0; i < vLine.size(); i++)
			{
				string sHash = vLine[i];
				if (NormalizeHash(sHash))
					vHash.push_back(sHash);
				else
					throw std::invalid_argument("invalid hexadecimal hash");
			}
		}
		else
			throw std::runtime_error("cannot open "+sPathName);
	}
	else if (sInputType == "-f")
	{
		fCrackerType = false;

		string sPathName = sInput;
		LoadLMHashFromPwdumpFile(sPathName, vUserName, vLMHash, vNTLMHash);
	}
	else
	{
		Usage();
		return 1;
	}

	if (fCrackerType && vHash.size() == 0)
		return 1;
	if (!fCrackerType && vLMHash.size() == 0)
		return 1;

	// hs
	CHashSet hs;
	if (fCrackerType)
	{
		int i;
		for (i = 0; i < vHash.size(); i++)
			hs.AddHash(vHash[i]);
	}
	else
	{
		int i;
		for (i = 0; i < vLMHash.size(); i++)
		{
			hs.AddHash(vLMHash[i].substr(0, 16));
			hs.AddHash(vLMHash[i].substr(16, 16));
		}
	}

	// Run
	CCrackEngine ce(report.memoryLimit, report.threads);
	bool searched = ce.Run(vPathName, hs);
	if (int sig = CCrackEngine::StopSignal(); sig != 0)
		return 128 + sig;

	// Statistics
	PrintStatistics(ce, hs, report, telemetry.get());
	if (!searched) return 1;

	// Result
	printf("result\n");
	printf("-------------------------------------------------------\n");
	if (fCrackerType)
	{
		int i;
		for (i = 0; i < vHash.size(); i++)
		{
			string sPlain, sBinary;
			if (!hs.GetPlain(vHash[i], sPlain, sBinary))
			{
				sPlain  = "<notfound>";
				sBinary = "<notfound>";
			}

			printf("%s  %s  hex:%s\n", vHash[i].c_str(), sPlain.c_str(), sBinary.c_str());
		}
	}
	else
	{
		int i;
		for (i = 0; i < vLMHash.size(); i++)
		{
			string sPlain1, sBinary1;
			bool fPart1Found = hs.GetPlain(vLMHash[i].substr(0, 16), sPlain1, sBinary1);
			if (!fPart1Found)
			{
				sPlain1  = "<notfound>";
				sBinary1 = "<notfound>";
			}

			string sPlain2, sBinary2;
			bool fPart2Found = hs.GetPlain(vLMHash[i].substr(16, 16), sPlain2, sBinary2);
			if (!fPart2Found)
			{
				sPlain2  = "<notfound>";
				sBinary2 = "<notfound>";
			}

			string sPlain = sPlain1 + sPlain2;
			string sBinary = sBinary1 + sBinary2;

			// Correct case
			if (fPart1Found && fPart2Found)
			{
				unsigned char NTLMHash[16];
				int nHashLen;
				if (!ParseHash(vNTLMHash[i], NTLMHash, nHashLen, sizeof(NTLMHash)) || nHashLen != 16)
					throw std::invalid_argument("invalid NTLM hash in pwdump record");
				string sNTLMPassword;
				if (LMPasswordCorrectCase(sPlain, NTLMHash, sNTLMPassword))
				{
					sPlain = sNTLMPassword;
					sBinary = HexToStr((const unsigned char*)sNTLMPassword.c_str(), sNTLMPassword.size());
				}
				else
					printf("case correction for password %s fail!\n", sPlain.c_str());
			}

			// Display
			printf("%-14s  %s  hex:%s\n", vUserName[i].c_str(),
					sPlain.c_str(),
					sBinary.c_str());
		}
	}

	if (telemetry) telemetry->success();
	return 0;
}

int main(int argc, char** argv) { return mirage::runTool("rcrack",argc,argv,lookup); }
