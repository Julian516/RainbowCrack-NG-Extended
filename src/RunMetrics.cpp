#include "RunMetrics.h"
#include "FileIntegrity.h"
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <type_traits>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#else
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace mirage {
namespace fs = std::filesystem;
namespace {
struct Usage { double cpu; std::uint64_t rss; };
Usage usage() {
#ifdef _WIN32
    FILETIME creation, exit, kernel, user;
    PROCESS_MEMORY_COUNTERS mem{};
    if (!GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user) ||
        !GetProcessMemoryInfo(GetCurrentProcess(), &mem, sizeof(mem)))
        throw std::runtime_error("cannot measure process usage");
    auto ticks = [](FILETIME t) { return (std::uint64_t(t.dwHighDateTime) << 32) + t.dwLowDateTime; };
    return {(ticks(kernel) + ticks(user)) * 1e-7, mem.PeakWorkingSetSize};
#else
    rusage u{};
    if (getrusage(RUSAGE_SELF, &u)) throw std::runtime_error("getrusage failed");
    auto sec = [](timeval t) { return t.tv_sec + t.tv_usec * 1e-6; };
#ifdef __APPLE__
    constexpr int rssUnit = 1;
#else
    constexpr int rssUnit = 1024;
#endif
    return {sec(u.ru_utime) + sec(u.ru_stime), std::uint64_t(u.ru_maxrss) * rssUnit};
#endif
}

class MemoryLimit {
#ifdef _WIN32
    HANDLE job = nullptr;
#else
    rlimit previous{};
    bool changed = false;
#endif
public:
    void apply(std::uint64_t bytes) {
        if (!bytes) return;
        if (usage().rss >= bytes) throw std::runtime_error("memory limit below current process footprint");
#ifdef _WIN32
        if (bytes > SIZE_MAX) throw std::invalid_argument("limit exceeds addressable size");
        job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.ProcessMemoryLimit = static_cast<SIZE_T>(bytes);
        if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info)) ||
            !AssignProcessToJobObject(job, GetCurrentProcess()))
            throw std::runtime_error("cannot enforce process memory limit");
#else
        if (getrlimit(RLIMIT_AS, &previous)) throw std::runtime_error("getrlimit failed");
        auto limit = previous;
        limit.rlim_cur = std::min<std::uint64_t>(bytes, previous.rlim_cur);
        if (setrlimit(RLIMIT_AS, &limit)) throw std::runtime_error("setrlimit failed");
        changed = true;
#endif
    }
    ~MemoryLimit() {
#ifdef _WIN32
        if (job) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION clear{};
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, &clear, sizeof(clear));
            CloseHandle(job);
        }
#else
        if (changed) setrlimit(RLIMIT_AS, &previous);
#endif
    }
};

std::uint64_t positive(std::string_view s, const std::string& flag) {
    std::uint64_t n{};
    auto end = s.data() + s.size();
    auto r = std::from_chars(s.data(), end, n);
    if (r.ec != std::errc{} || r.ptr != end || n == 0) throw std::invalid_argument(flag + " needs a positive integer");
    return n;
}
std::string quote(const std::string& s) {
    std::ostringstream o;
    o << '"';
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') o << '\\' << c;
        else if (c < 32) o << "\\u" << std::hex << std::setfill('0') << std::setw(4) << int(c);
        else o << c;
    }
    o << '"';
    return o.str();
}
template<class T> void fields(std::ostream& out, const std::map<std::string,T>& m) {
    out << '{';
    bool first = true;
    for (const auto& pair : m) {
        if (!first) out << ',';
        first = false;
        out << quote(pair.first) << ':';
        if constexpr (std::is_same_v<T,std::string>) out << quote(pair.second);
        else out << pair.second;
    }
    out << '}';
}

void checkDestination(const std::string& path) {
    if (!fs::exists(path)) return;
    if (!fs::is_regular_file(path)) throw std::runtime_error("JSON destination must be a regular file");
    std::ifstream in(path, std::ios::binary);
    char mark[64]{};
    in.getline(mark, sizeof(mark));
    if (std::string(mark) != "{\"schema\":\"rcng.run.v1\",")
        throw std::runtime_error("JSON destination already contains other data");
}

void save(const RunMetrics& r, int code, double wall, Usage u) {
    checkDestination(r.jsonPath);
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out << std::setprecision(17) << "{\"schema\":\"rcng.run.v1\",\n\"tool\":" << quote(r.tool)
        << ",\"status\":" << quote(code == 0 ? "success" : code >= 128 ? "interrupted" : "error")
        << ",\"exit_code\":" << code << ",\"wall_seconds\":" << wall << ",\"cpu_seconds\":" << u.cpu
        << ",\"peak_rss_bytes\":" << u.rss << ",\"memory_limit_bytes\":";
    if (r.memoryLimit) out << r.memoryLimit; else out << "null";
    out << ",\"threads_requested\":" << r.threads << ",\"parameters\":";
    fields(out,r.parameters);
    out << ",\"counters\":"; fields(out,r.counters);
    out << ",\"measurements\":"; fields(out,r.measurements);
    out << ",\"throughput\":";
    if (r.workUnit.empty() || wall <= 0) out << "null";
    else out << "{\"unit\":" << quote(r.workUnit) << ",\"count\":" << r.workCount
             << ",\"per_second\":" << r.workCount / wall << '}';
    out << "}\n";
    auto data = out.str();
    atomicText(r.jsonPath,data);
}
}

bool samePath(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
    auto x = fs::weakly_canonical(fs::absolute(a)), y = fs::weakly_canonical(fs::absolute(b));
#ifdef _WIN32
    if (CompareStringOrdinal(x.c_str(), -1, y.c_str(), -1, TRUE) == CSTR_EQUAL) return true;
#endif
    return x == y || (fs::exists(x) && fs::exists(y) && fs::equivalent(x,y));
}
void RunMetrics::protect(const std::string& path) {
    if (!resultsPath.empty() && (samePath(resultsPath,path) || samePath(resultsPath+".state",path)))
        throw std::invalid_argument("results path conflicts with an input or output");
    if (samePath(jsonPath, path)) {
        jsonPath.clear();
        throw std::invalid_argument("metrics JSON conflicts with an input or output file");
    }
}
void RunMetrics::requireMemory(std::uint64_t bytes) const {
    if (memoryLimit && bytes > memoryLimit) throw std::runtime_error("working set exceeds --memory-limit");
}

int runTool(const char* tool, int argc, char** argv, Entry entry) {
    RunMetrics r;
    r.tool = tool;
    auto start = std::chrono::steady_clock::now();
    int code = 1;
    double initialCpu = 0;
    try {
        std::vector<char*> args{argv[0]};
        for (int i = 1; i < argc; ++i) {
            if (std::string_view(argv[i]) == "--metrics-json") {
                if (++i == argc || !*argv[i] || std::string_view(argv[i]).find("--") == 0 || !r.jsonPath.empty())
                    throw std::invalid_argument("--metrics-json needs one output path");
                r.jsonPath = argv[i];
            } else args.push_back(argv[i]);
        }
        if (!r.jsonPath.empty()) { checkDestination(r.jsonPath); initialCpu = usage().cpu; }
        std::vector<char*> rest{args[0]};
        for (std::size_t i = 1; i < args.size(); ++i) {
            std::string_view flag(args[i]);
            if (flag == "--quiet") { r.quiet = true; continue; }
            if (flag == "--verbose") { r.verbose = true; continue; }
            if (flag == "--resume") { r.resume = true; continue; }
            if (flag == "--verify" && r.tool == "rtsort") { r.verify = true; continue; }
            if (flag == "--results" && r.tool == "rcrack") {
                if (++i == args.size() || !*args[i] || std::string_view(args[i]).find("--") == 0) throw std::invalid_argument("--results needs a path");
                r.resultsPath = args[i];
                continue;
            }
            if (flag == "--batch-size" && r.tool == "rcrack") {
                if (++i == args.size()) throw std::invalid_argument("missing batch size");
                auto n = positive(args[i],"--batch-size");
                if (n > INT32_MAX) throw std::invalid_argument("batch too large");
                r.batchSpecified = true;
                r.batchSize = static_cast<unsigned>(n);
                continue;
            }
            bool argon = flag == "--argon2-m" || flag == "--argon2-t" || flag == "--argon2-p";
            if (flag != "--threads" && flag != "--memory-limit" && !argon) { rest.push_back(args[i]); continue; }
            if (++i == args.size()) throw std::invalid_argument("missing value for " + std::string(flag));
            auto n = positive(args[i], std::string(flag));
            if (flag == "--threads") {
                if (n > 64) throw std::invalid_argument("--threads accepts 1..64");
                r.threads = int(n);
            } else if (flag == "--memory-limit") {
                if (n > (UINT64_MAX >> 20)) throw std::invalid_argument("memory limit too large");
                r.memoryLimit = n << 20;
            } else {
                if (r.tool == "rtsort" || n > UINT32_MAX) throw std::invalid_argument("invalid Argon2id option");
                (flag == "--argon2-m" ? r.argonMemory : flag == "--argon2-t" ? r.argonPasses : r.argonLanes) = unsigned(n);
            }
        }
        if (r.quiet && r.verbose) throw std::invalid_argument("--quiet conflicts with --verbose");
        if (!r.resultsPath.empty() && (samePath(r.jsonPath,r.resultsPath) || samePath(r.jsonPath,r.resultsPath + ".state"))) {
            r.jsonPath.clear();
            throw std::invalid_argument("results, checkpoint and JSON need distinct paths");
        }
        if (rest.size() == 2 && std::string_view(rest[1]) == "--version") {
            std::printf("RainbowCrack-NG Extended %s (CLI 1, rt-16)\n",tool);
            code = 0;
        } else if (rest.size() == 2 && std::string_view(rest[1]) == "--help") {
            if (r.tool == "rtgen") std::puts("rtgen HASH CHARSET MIN MAX INDEX LENGTH COUNT SUFFIX [--coverage] [--start-chain N] [--metrics-file PATH] [--metrics-interval N] [--metrics-per-thread] [--resume]\nrtgen HASH CHARSET MIN MAX INDEX -bench [repetitions]");
            if (r.tool == "rtsort") std::puts("rtsort TABLE [--verify | --resume] [--metrics-file PATH] [--metrics-interval N]");
            if (r.tool == "rcrack") std::puts("rcrack TABLE... (-h HASH | -l FILE | -f FILE | --test-plains FILE)\n"
                                             "rcrack --check-corpus FILE\n"
                                             "Corpus options: --results PATH --batch-size N --resume\n"
                                             "--test-plains uses --threads N for reference hashing and table lookup (default 1).\n"
                                             "-h, -l, -f and --check-corpus use one thread.\n"
                                             "Metrics: --metrics-file PATH --metrics-interval N");
            if (r.tool != "rtsort") std::puts("Argon2id options: --argon2-m KiB --argon2-t passes --argon2-p lanes");
            std::puts("Common: --threads N --memory-limit MiB --metrics-json PATH --quiet --verbose --help --version");
            code = 0;
        } else {
            if (r.quiet) {
#ifdef _WIN32
                const char* sink = "NUL";
#else
                const char* sink = "/dev/null";
#endif
                if (!std::freopen(sink,"w",stdout)) throw std::runtime_error("cannot suppress standard output");
            }
            if (r.verbose) std::fprintf(stderr,"%s: threads=%d memory_limit_bytes=%llu\n",tool,r.threads,
                                        static_cast<unsigned long long>(r.memoryLimit));
            MemoryLimit limit;
            limit.apply(r.memoryLimit);
            rest.push_back(nullptr);
            code = entry(int(rest.size() - 1), rest.data(), r);
            if (r.verbose || (r.quiet && code)) std::fprintf(stderr,"%s: exit=%d\n",tool,code);
        }
    } catch (const std::exception& e) { std::fprintf(stderr, "%s: %s\n", tool, e.what()); }
    if (!r.jsonPath.empty()) {
        try {
            auto u = usage(); u.cpu -= initialCpu;
            save(r, code, std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count(), u);
        } catch (const std::exception& e) { std::fprintf(stderr, "metrics JSON: %s\n", e.what()); return 1; }
    }
    return code;
}
}
