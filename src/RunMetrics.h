#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace mirage {

struct RunMetrics {
    std::string tool, jsonPath, workUnit, resultsPath;
    bool batchSpecified = false;
    bool quiet = false, verbose = false, resume = false, verify = false;
    unsigned batchSize = 512;
    std::uint64_t memoryLimit = 0, workCount = 0;
    int threads = 1;
    std::optional<unsigned> argonMemory, argonPasses, argonLanes;
    std::map<std::string, std::string> parameters;
    std::map<std::string, std::uint64_t> counters;
    std::map<std::string, double> measurements;
    void protect(const std::string& path);
    void requireMemory(std::uint64_t bytes) const;
};

using Entry = int (*)(int, char**, RunMetrics&);
int runTool(const char* tool, int argc, char** argv, Entry entry);
bool samePath(const std::string&, const std::string&);

} // namespace mirage
