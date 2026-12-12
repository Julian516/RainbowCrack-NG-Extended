/*
   RainbowCrack - Copyright (C) Zhu Shuanglei <shuanglei@hotmail.com>
   Sort legacy 16-byte records by endpoint, breaking ties by start index.
*/
#include "Public.h"
#include "RunMetrics.h"
#include "Telemetry.h"
#include "Workers.h"
#include "TableValidation.h"
#include <algorithm>
#include <charconv>
#include <csignal>
#include <cstring>
#include <optional>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#ifdef _WIN32
#include <windows.h>
#endif

namespace fs = std::filesystem;
namespace {
static_assert(sizeof(RainbowChain) == 16);
bool lessRecord(const RainbowChain& a, const RainbowChain& b) {
    return a.nIndexE != b.nIndexE ? a.nIndexE < b.nIndexE : a.nIndexS < b.nIndexS;
}

class Runs {
    fs::path directory;
    unsigned next = 0;
public:
    explicit Runs(const fs::path& table) {
        for (unsigned id = 0;; ++id) {
            directory = table.string() + ".sort." + std::to_string(id);
            if (fs::create_directory(directory)) break;
        }
    }
    fs::path newRun() { return directory / std::to_string(next++); }
    ~Runs() { std::error_code error; fs::remove_all(directory,error); }
};

volatile std::sig_atomic_t stop = 0;
void onSignal(int signal) { stop = signal; }

// Each durable block is published data-first, checksum-last. Merges are reproducible
// from those blocks and use separate temporary files.
class SortCheckpoint {
    fs::path directory;
public:
    bool published = false;
    explicit SortCheckpoint(const fs::path& table) : directory(table.string()+".rtsort-state") {
        if (fs::is_symlink(fs::symlink_status(directory))) throw std::runtime_error("invalid sort checkpoint directory");
        auto source = mirage::tableSeal(table);
        if (fs::create_directory(directory))
            mirage::atomicText(directory/"source",source);
        else if (fs::exists(directory/"published") && mirage::smallText(directory/"published") == source)
            published = true;
        else if (mirage::smallText(directory/"source") != source)
            throw std::runtime_error("sort checkpoint refers to different input");
    }
    fs::path block(size_t i) const {
        auto path = directory/("block."+std::to_string(i));
        if (fs::is_symlink(fs::symlink_status(path))) throw std::runtime_error("invalid sort checkpoint block");
        return path;
    }
    std::uint64_t restore(size_t i) const {
        auto p = block(i);
        if (!fs::exists(p.string()+".sha256")) return 0;
        auto n = fs::file_size(p);
        if (!n || n%sizeof(RainbowChain) || mirage::smallText(p.string()+".sha256") != mirage::fingerprint(p))
            throw std::runtime_error("invalid sorted block in checkpoint");
        return n/sizeof(RainbowChain);
    }
    void commit(size_t i) const {
        auto p = block(i);
        mirage::atomicText(p.string()+".sha256",mirage::fingerprint(p));
    }
    void publishing(const std::string& seal) { mirage::atomicText(directory/"published",seal); }
    void finish() {
        // Remove only files owned by this format.
        for (size_t i = 0; fs::exists(block(i)); ++i) {
            fs::remove(block(i));
            fs::remove(block(i).string()+".sha256");
        }
        fs::remove(directory/"source");
        fs::remove(directory/"published");
        std::error_code error;
        fs::remove(directory,error);
    }
};

void sortBlock(std::vector<RainbowChain>& v, int threads) {
    const size_t n = v.size();
    mirage::runWorkers(threads, [&](int t) {
        std::sort(v.begin() + n*t/threads, v.begin() + n*(t+1)/threads,lessRecord);
    });
    for (int width = 1; width < threads; width *= 2) {
        for (int t = 0; t + width < threads; t += 2*width)
            std::inplace_merge(v.begin() + n*t/threads, v.begin() + n*(t+width)/threads,
                               v.begin() + n*std::min(t+2*width,threads)/threads, lessRecord);
    }
}

bool nextRecord(std::ifstream& in, RainbowChain& record) {
    if (in.read(reinterpret_cast<char*>(&record),sizeof(record))) return true;
    if (in.eof() && !in.bad() && in.gcount() == 0) return false;
    throw std::runtime_error("incomplete temporary sort record");
}

void merge(const fs::path& a, const fs::path& b, const fs::path& outPath) {
    std::ifstream left(a,std::ios::binary), right(b,std::ios::binary);
    if (!left || !right) throw std::runtime_error("cannot reopen sort run");
    std::ofstream out(outPath,std::ios::binary);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    RainbowChain x{}, y{};
    bool hasX = nextRecord(left,x), hasY = nextRecord(right,y);
    while (hasX || hasY) {
        bool takeLeft = !hasY || (hasX && !lessRecord(y,x));
        auto& current = takeLeft ? x : y;
        out.write(reinterpret_cast<const char*>(&current),sizeof(current));
        if (stop) throw std::runtime_error("sort interrupted");
        if (takeLeft) hasX = nextRecord(left,x); else hasY = nextRecord(right,y);
    }
    out.close();
}

int sortTable(int argc, char** argv, mirage::RunMetrics& report) {
    if (argc < 2 || std::string(argv[1]) == "--help") {
        std::puts("usage: rtsort TABLE [--threads N] [--memory-limit MiB] [--metrics-json PATH] [--metrics-file PATH] [--metrics-interval N]");
        return argc == 2 ? 0 : 1;
    }
    mirage::MetricsOptions metrics;
    metrics.chains = false;
    for (int i = 2; i < argc; ++i) {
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
            throw std::invalid_argument("unexpected argument: " + std::string(option));
        }
    }
    fs::path table = argv[1];
    report.protect(table.string());
    report.protect(table.string() + ".argon2");
    report.protect(table.string() + ".integrity");
    for (auto ext : {".coverage.bin",".hashed-coverage.bin"}) report.protect(table.string()+ext);
    report.protect("charset.txt");
    if (table.extension() != ".rt" || !fs::is_regular_file(table)) throw std::runtime_error("expected a regular table file");
    table = fs::canonical(table);
    if (report.verify && report.resume) throw std::invalid_argument("--verify conflicts with --resume");
    report.protect(table.string()+".lock");
    std::optional<mirage::FileLock> lock;
    if (!report.verify) lock.emplace(table.string()+".lock");
    mirage::validateTable(table.string(),report.verify,report,true);
    const auto bytes = fs::file_size(table);
    if (bytes % sizeof(RainbowChain)) throw std::runtime_error("table contains an incomplete record");
    report.parameters["resume"] = report.resume ? "true" : "false";
    report.parameters["table"] = table.filename().string();
    report.workUnit = "records";
    const auto records = bytes / sizeof(RainbowChain);
    report.counters["records_input"] = records;
    report.counters["records_published"] = 0;
    report.counters["threads_used"] = 0;
    std::unique_ptr<mirage::Telemetry> telemetry;
    if (!metrics.file.empty()) {
        const auto name = table.filename().string();
        const auto algorithm = name.substr(0, name.find('_'));
        telemetry = std::make_unique<mirage::Telemetry>(metrics, algorithm, report.threads, 0, 0, 0);
        telemetry->setGauge("records_input", records);
        telemetry->setGauge("records_resumed", 0);
        telemetry->setGauge("records_remaining", records);
        telemetry->setGauge("merge_runs_remaining", 0);
        telemetry->setGauge("threads_used", 0);
        telemetry->setCounter("records_processed_total", 0);
        telemetry->setCounter("records_published_total", 0);
    }
    if (report.verify) {
        report.workUnit = "verified_records";
        report.workCount = report.counters["records_verified"] = records;
        if (telemetry) telemetry->success();
        return 0;
    }
    if (!bytes) {
        if (telemetry) telemetry->success();
        return 0;
    }
    const auto budget = report.memoryLimit ? report.memoryLimit : std::max<std::uint64_t>(32ULL<<20,GetAvailPhysMemorySize());
    // Leave room for merge scratch, thread stacks, streams and the rest of the process.
    const std::uint64_t capacity = std::max<std::uint64_t>(1, std::min<std::uint64_t>(budget/4,128ULL<<20) / sizeof(RainbowChain));
    std::ifstream input(table,std::ios::binary);
    input.exceptions(std::ios::badbit | std::ios::failbit);
    std::optional<SortCheckpoint> saved;
    if (report.resume) {
        saved.emplace(table);
        if (saved->published) {
            mirage::verifyRecords(table,true);
            saved->finish();
            report.counters["records_already_published"] = records;
            if (telemetry) {
                telemetry->setGauge("records_remaining", 0);
                telemetry->setCounter("records_published_total", records);
                telemetry->success();
            }
            return 0;
        }
    }
    std::signal(SIGINT,onSignal);
    std::signal(SIGTERM,onSignal);
#ifdef SIGBREAK
    std::signal(SIGBREAK,onSignal);
#endif
    Runs tmp(table);
    std::vector<fs::path> runs;
    auto remaining = bytes / sizeof(RainbowChain);
    while (saved && remaining) {
        auto n = saved->restore(runs.size());
        if (!n) break;
        if (n > remaining) throw std::runtime_error("sort checkpoint exceeds input size");
        runs.push_back(saved->block(runs.size()));
        remaining -= n;
        report.counters["records_resumed"] += n;
    }
    if (telemetry) {
        telemetry->setGauge("records_resumed", report.counters["records_resumed"]);
        telemetry->setGauge("records_remaining", remaining);
    }
    input.seekg(bytes-remaining*sizeof(RainbowChain));
    std::uint64_t processed = 0;
    while (remaining) {
        if (stop) return 128+stop;
        const auto count = static_cast<size_t>(std::min<std::uint64_t>(remaining,capacity));
        std::vector<RainbowChain> block(count);
        auto blockBytes = static_cast<std::streamsize>(count*sizeof(RainbowChain));
        input.read(reinterpret_cast<char*>(block.data()),blockBytes);
        // Keep small tables sequential; a parallel task needs at least 16K records.
        int workers = std::min(report.threads, std::max(1,int(count/16384)));
        sortBlock(block,workers);
        report.counters["threads_used"] = std::max<std::uint64_t>(report.counters["threads_used"],workers);
        runs.push_back(saved ? saved->block(runs.size()) : tmp.newRun());
        std::ofstream out(runs.back(),std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(block.data()),blockBytes);
        out.close();
        if (saved) saved->commit(runs.size()-1);
        remaining -= count;
        processed += count;
        if (telemetry) {
            telemetry->setGauge("records_remaining", remaining);
            telemetry->setGauge("threads_used", report.counters["threads_used"]);
            telemetry->setCounter("records_processed_total", processed);
        }
    }
    input.close();
    report.counters["initial_runs"] = runs.size();
    if (telemetry) telemetry->setGauge("merge_runs_remaining", runs.size());
    while (runs.size() > 1) {
        std::vector<fs::path> merged;
        for (size_t i = 0; i < runs.size(); i += 2) {
            if (i+1 == runs.size()) { merged.push_back(runs[i]); break; }
            auto output = tmp.newRun();
            try { merge(runs[i],runs[i+1],output); }
            catch (...) { if (stop) return 128+stop; throw; }
            merged.push_back(output);
            for (const auto& p : {runs[i],runs[i+1]})
                if (!saved || p.parent_path() == output.parent_path()) fs::remove(p);
        }
        runs.swap(merged);
        if (telemetry) telemetry->setGauge("merge_runs_remaining", runs.size());
    }
    if (fs::file_size(runs.front()) != bytes || fs::file_size(table) != bytes)
        throw std::runtime_error("table size changed while sorting");
    mirage::verifyRecords(runs.front(),true);
    auto before = mirage::tableSeal(table);
    auto after = before;
    after.replace(after.find('\n') + 1,64,mirage::fingerprint(runs.front()));
    // Both versions are valid across the crash window between the two renames.
    if (stop) return 128+stop;
    if (saved) {
        saved->publishing(after);
        // Keep the last durable block available until the sorted table is published.
        if (runs.front() == saved->block(0)) {
            auto copy = tmp.newRun();
            fs::copy_file(runs.front(),copy);
            runs.front() = copy;
        }
    }
    mirage::atomicText(table.string()+".integrity",before + "or\n" + after);
    fs::permissions(runs.front(),fs::status(table).permissions());
#ifdef _WIN32
    if (!MoveFileExW(runs.front().c_str(),table.c_str(),MOVEFILE_REPLACE_EXISTING))
        throw std::runtime_error("cannot publish sorted table");
#else
    fs::rename(runs.front(),table);
#endif
    mirage::atomicText(table.string()+".integrity",after);
    if (saved) saved->finish();
    report.workCount = report.counters["records_published"] = records;
    if (telemetry) {
        telemetry->setGauge("records_remaining", 0);
        telemetry->setGauge("merge_runs_remaining", 0);
        telemetry->setCounter("records_published_total", records);
        telemetry->success();
    }
    return 0;
}
}
int main(int argc, char** argv) { return mirage::runTool("rtsort",argc,argv,sortTable); }
