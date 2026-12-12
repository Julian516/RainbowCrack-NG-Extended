#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace mirage {

// Each counter has exactly one writer. Reader and writer never contend on an RMW.
struct LocalCounter {
    std::atomic<std::uint64_t> value{0};
    void add(std::uint64_t n = 1) noexcept {
        value.store(value.load(std::memory_order_relaxed) + n, std::memory_order_release);
    }
    std::uint64_t read() const noexcept { return value.load(std::memory_order_acquire); }
};

struct alignas(64) WorkerCounters {
    LocalCounter hashes, reductions, started, completed, hashNanoseconds;
};

struct MetricsOptions {
    std::string file;
    int interval = 5;
    bool perThread = false;
    bool chains = true;  // publish the rtgen hash/chain counters
};

class Telemetry {
public:
    using Clock = std::chrono::steady_clock;
    Telemetry(const MetricsOptions&, const std::string& algorithm, int threads,
              int length, int target, int resumed);
    ~Telemetry();
    WorkerCounters* worker(int id) { return &workers[id]; }
    void wrote(unsigned count) { written.add(count); }
    void success() { succeeded.store(true, std::memory_order_relaxed); }
    // Tool-defined metrics. Names must be static strings, valid Prometheus
    // metric names, unique across counters and gauges.
    void setCounter(const char* name, std::uint64_t value) noexcept {
        std::lock_guard<std::mutex> lock(toolMutex);
        toolCounters[name].store(value, std::memory_order_relaxed);
    }
    void setGauge(const char* name, std::uint64_t value) noexcept {
        std::lock_guard<std::mutex> lock(toolMutex);
        toolGauges[name].store(value, std::memory_order_relaxed);
    }

private:
    void publish(bool active) noexcept;
    void run();
    const MetricsOptions options;
    const int threads, length, target, resumed;
    const Clock::time_point start = Clock::now();
    std::string labels;
    int allocatedCpus = 0;
    std::unique_ptr<WorkerCounters[]> workers;
    LocalCounter written;
    std::map<std::string, std::atomic<std::uint64_t>> toolCounters, toolGauges;
    std::mutex toolMutex;
    std::mutex mutex;
    std::condition_variable wake;
    bool stopping = false, exportFailed = false;
    std::atomic<bool> succeeded{false};
    std::thread reporter;
};

} // namespace mirage
