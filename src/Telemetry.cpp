#include "Telemetry.h"

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace mirage {
namespace {
std::string env(const char* name, const std::string& fallback = {}) {
    const char* value = std::getenv(name);
    return value && *value ? value : fallback;
}

std::string quote(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '\n') out += "\\n";
        else {
            if (c == '"' || c == '\\') out += '\\';
            out += c;
        }
    }
    return out + '"';
}

std::string hostname() {
    char name[256]{};
#ifdef _WIN32
    DWORD len = sizeof(name);
    if (GetComputerNameA(name, &len)) return name;
#else
    if (gethostname(name, sizeof(name) - 1) == 0) return name;
#endif
    return "unknown";
}

unsigned long processId() {
#ifdef _WIN32
    return GetCurrentProcessId();
#else
    return static_cast<unsigned long>(getpid());
#endif
}

// The temporary file is exclusive, lives on the same filesystem and does not end in .prom.
void replaceFile(const std::string& path, const std::string& contents) {
    static std::atomic<unsigned> serial{0};
    std::string tmp;
    FILE* f;
    do {
        tmp = path + ".tmp." + std::to_string(processId()) + "." + std::to_string(serial++);
        f = std::fopen(tmp.c_str(), "wbx");
    } while (!f && errno == EEXIST);
    if (!f) throw std::system_error(errno, std::generic_category(), "create temporary file");
    int error = 0;
    if (std::fwrite(contents.data(), 1, contents.size(), f) != contents.size()) error = errno ? errno : EIO;
    if (std::fclose(f) != 0 && !error) error = errno;
    if (!error) {
#ifdef _WIN32
        if (MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) return;
        auto code = GetLastError();
        std::remove(tmp.c_str());
        throw std::system_error(code, std::system_category(), "replace metrics file");
#else
        if (std::rename(tmp.c_str(), path.c_str()) == 0) return;
        error = errno;
#endif
    }
    std::remove(tmp.c_str());
    throw std::system_error(error, std::generic_category(), "write metrics file");
}
}

Telemetry::Telemetry(const MetricsOptions& config, const std::string& algorithm, int n,
                     int chainLength, int chainTarget, int existing)
    : options(config), threads(n), length(chainLength), target(chainTarget), resumed(existing),
      workers(new WorkerCounters[n]) {
    auto job = env("SLURM_JOB_ID");
    auto dir = env("MIRAGE_JOB_DIR");
#ifdef _WIN32
    constexpr char separators[] = "/\\";
#else
    constexpr char separators[] = "/";
#endif
    dir.erase(dir.find_last_not_of(separators) + 1);
    auto campaign = env("MIRAGE_CAMPAIGN_ID", dir.substr(dir.find_last_of(separators) + 1));
    if (campaign.empty()) campaign = job.empty()
        ? "local-" + std::to_string(processId()) + "-" + std::to_string(start.time_since_epoch().count())
        : "job-" + job;
    labels = "campaign_id=" + quote(campaign) + ",job_id=" + quote(job)
           + ",node=" + quote(env("SLURMD_NODENAME", hostname()))
           + ",rank=" + quote(env("SLURM_PROCID", "0")) + ",algorithm=" + quote(algorithm);
    auto cpus = env("SLURM_CPUS_PER_TASK");
    auto parsed = std::from_chars(cpus.data(), cpus.data() + cpus.size(), allocatedCpus);
    if (parsed.ec != std::errc{} || parsed.ptr != cpus.data() + cpus.size()) allocatedCpus = 0;
    publish(true);
    try { reporter = std::thread(&Telemetry::run, this); }
    catch (const std::system_error& e) { std::fprintf(stderr, "Periodic telemetry unavailable: %s\n", e.what()); }
}

void Telemetry::run() {
    std::unique_lock<std::mutex> lock(mutex);
    auto period = std::chrono::seconds(options.interval);
    auto next = Clock::now() + period;
    while (!wake.wait_until(lock, next, [this] { return stopping; })) {
        lock.unlock();
        publish(true);
        lock.lock();
        next += period;
        if (next <= Clock::now()) next = Clock::now() + period;
    }
}

Telemetry::~Telemetry() {
    {
        std::lock_guard<std::mutex> lock(mutex);
        stopping = true;
    }
    wake.notify_one();
    if (reporter.joinable()) reporter.join();
    publish(false);
}

void Telemetry::publish(bool active) noexcept {
    try {
        const auto committed = written.read();
        std::ostringstream out;
        out.exceptions(std::ios::failbit | std::ios::badbit);
        out.imbue(std::locale::classic());
        out << std::setprecision(17);
        auto sample = [&](const char* name, auto value, int tid = -1) {
            out << "mirage_" << name << '{' << labels;
            if (tid >= 0) out << ",thread=\"" << tid << '"';
            out << "} " << value << '\n';
        };
        auto metric = [&](const char* name, auto value, const char* kind = "gauge") {
            out << "# TYPE mirage_" << name << ' ' << kind << '\n';
            sample(name, value);
        };
        if (options.chains) {
            enum { Completed, Started, Reductions, Hashes, Duration, Fields };
            using Row = std::array<std::uint64_t, Fields>;
            std::vector<Row> rows(threads);
            Row totals{};
            for (int i = 0; i < threads; ++i) {
                auto& w = workers[i];
                // Read downstream events first so an in-flight chain can never appear completed before it starts.
                rows[i] = {w.completed.read(), w.started.read(), w.reductions.read(), w.hashes.read(), w.hashNanoseconds.read()};
                for (int k = 0; k < Fields; ++k) totals[k] += rows[i][k];
            }
            const char* names[] = {"chains_completed_total", "chains_started_total", "reductions_total",
                                   "hashes_total", "hash_duration_seconds_total"};
            for (int k = 0; k < Fields; ++k) {
                out << "# TYPE mirage_" << names[k] << " counter\n";
                auto emit = [&](const Row& row, int tid) {
                    if (k == Duration) sample(names[k], row[k] / 1e9, tid);
                    else sample(names[k], row[k], tid);
                };
                emit(totals, -1);
                if (options.perThread)
                    for (int i = 0; i < threads; ++i) emit(rows[i], i);
            }
            metric("chains_written_total", committed, "counter");
            metric("chains_resumed", resumed);
            metric("chains_target", target);
            metric("chain_length", length);
        }
        metric("threads", threads);
        if (allocatedCpus > 0) metric("slurm_cpus_per_task", allocatedCpus);
        {
            std::lock_guard<std::mutex> lock(toolMutex);
            for (const auto& pair : toolCounters) {
                out << "# TYPE mirage_" << pair.first << " counter\n";
                sample(pair.first.c_str(), pair.second.load(std::memory_order_relaxed));
            }
            for (const auto& pair : toolGauges) {
                out << "# TYPE mirage_" << pair.first << " gauge\n";
                sample(pair.first.c_str(), pair.second.load(std::memory_order_relaxed));
            }
        }
        metric("elapsed_seconds", std::chrono::duration<double>(Clock::now() - start).count());
        metric("snapshot_timestamp_seconds", std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count());
        metric("run_active", int(active));
        metric("run_success", int(!active && succeeded.load(std::memory_order_relaxed)));
        replaceFile(options.file, out.str());
        exportFailed = false;
    } catch (const std::exception& e) {
        if (!exportFailed) std::fprintf(stderr, "Telemetry %s: %s\n", options.file.c_str(), e.what());
        exportFailed = true;
    }
}
} // namespace mirage
