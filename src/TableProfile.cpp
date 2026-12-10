#include "TableProfile.h"
#include <array>
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#include <process.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace mirage {
namespace fs = std::filesystem;
static_assert(ARGON2_VERSION_NUMBER == 19, "metadata version must match libargon2");
namespace {
std::optional<Argon2idProfile> historical(const std::string& name) {
    if (name == "argon2idm4t2p1") return baseline;
    if (name == campaignRoutine) return campaign;
    return {};
}
void validate(Argon2idProfile p) {
    if (!p.lanes || p.lanes > ARGON2_MAX_LANES || !p.passes || p.memoryKiB < 8ULL * p.lanes ||
        p.memoryKiB > ARGON2_MAX_MEMORY) throw std::invalid_argument("invalid Argon2id m/t/p");
}
void match(const RunMetrics& r, Argon2idProfile p) {
    if ((r.argonMemory && *r.argonMemory != p.memoryKiB) || (r.argonPasses && *r.argonPasses != p.passes) ||
        (r.argonLanes && *r.argonLanes != p.lanes)) throw std::invalid_argument("Argon2id parameter mismatch");
}
std::string encode(const std::string& name, Argon2idProfile p) {
    return "RCNG_ARGON2ID_V1\nalgorithm=" + name + "\nm_kib=" + std::to_string(p.memoryKiB) +
           "\nt=" + std::to_string(p.passes) + "\np=" + std::to_string(p.lanes) +
           "\nversion=19\nsalt=" + projectSalt + "\ndigest_bytes=" + std::to_string(digestBytes) + "\n";
}
Argon2idProfile decode(const std::string& path, const std::string& name) {
    std::ifstream in(path, std::ios::binary);
    std::array<char, 512> buf{};
    in.read(buf.data(), buf.size());
    if (!in.eof() || in.bad()) throw std::runtime_error("unreadable or oversized metadata: " + path);
    std::string data(buf.data(), static_cast<size_t>(in.gcount()));
    std::istringstream lines(data);
    std::string line;
    std::getline(lines,line); std::getline(lines,line);
    auto number = [&](std::string key) {
        if (!std::getline(lines,line) || line.find(key) != 0) throw std::runtime_error("invalid metadata: " + path);
        unsigned value{};
        auto end = line.data() + line.size();
        auto parsed = std::from_chars(line.data() + key.size(), end, value);
        if (parsed.ec != std::errc{} || parsed.ptr != end) throw std::runtime_error("invalid metadata: " + path);
        return value;
    };
    Argon2idProfile p{number("m_kib="),number("t="),number("p=")};
    validate(p);
    if (data != encode(name,p)) throw std::runtime_error("inconsistent table metadata: " + path);
    return p;
}
}

void describeProfile(RunMetrics& r, Argon2idProfile p) {
    r.parameters["argon2_m_kib"] = std::to_string(p.memoryKiB);
    r.parameters["argon2_t"] = std::to_string(p.passes);
    r.parameters["argon2_p"] = std::to_string(p.lanes);
}

std::optional<Argon2idProfile> generationProfile(const std::string& name, const RunMetrics& r) {
    auto p = historical(name);
    if (name == customRoutine) {
        if (!r.argonMemory || !r.argonPasses || !r.argonLanes)
            throw std::invalid_argument("argon2id needs --argon2-m (KiB), --argon2-t and --argon2-p");
        p = Argon2idProfile{*r.argonMemory,*r.argonPasses,*r.argonLanes};
    }
    if (p) { validate(*p); match(r,*p); }
    else if (r.argonMemory || r.argonPasses || r.argonLanes) throw std::invalid_argument("Argon2id options require an Argon2id table");
    return p;
}

void recordProfile(const std::string& table, const std::string& name, Argon2idProfile p) {
    auto path = table + ".argon2";
    if (!fs::exists(path)) {
        if (name == customRoutine && fs::exists(table) && fs::file_size(table))
            throw std::runtime_error("custom table lacks generation metadata");
        auto data = encode(name,p);
#ifdef _WIN32
        auto pid = _getpid();
#else
        auto pid = getpid();
#endif
        std::string tmp;
        FILE* file;
        unsigned seq = 0;
        do {
            tmp = path + ".tmp." + std::to_string(pid) + "." + std::to_string(seq++);
            file = std::fopen(tmp.c_str(),"wbx");
        } while (!file && errno == EEXIST);
        if (!file) throw std::runtime_error("cannot create table metadata");
        bool ok = std::fwrite(data.data(),1,data.size(),file) == data.size();
#ifndef _WIN32
        if (ok && std::fflush(file) != 0) ok = false;
        if (ok && fsync(fileno(file)) != 0) ok = false;
#endif
        ok = std::fclose(file) == 0 && ok;
        std::error_code err;
        // Publish complete metadata without replacing a competing profile.
#ifdef _WIN32
        if (ok && !MoveFileExW(fs::path(tmp).c_str(),fs::path(path).c_str(),0))
            err = std::error_code(GetLastError(),std::system_category());
#else
        if (ok) fs::create_hard_link(tmp,path,err);
#endif
        std::remove(tmp.c_str());
        if (!ok || (err && err != std::errc::file_exists)) throw std::runtime_error("cannot publish table metadata");
    }
    auto actual = decode(path,name);
    if (!(p == actual)) throw std::runtime_error("generation parameters differ from existing table");
}

std::optional<Argon2idProfile> readProfile(const std::string& table, const RunMetrics& r) {
    auto file = fs::path(table).filename().string();
    auto name = file.substr(0,file.find('_'));
    auto p = historical(name);
    auto path = table + ".argon2";
    if (fs::exists(path)) {
        auto actual = decode(path,name);
        if ((!p && name != customRoutine) || (p && !(*p == actual))) throw std::runtime_error("profile differs from table name");
        p = actual;
    } else if (name == customRoutine) throw std::runtime_error("missing Argon2id table metadata");
    if (p) match(r,*p);
    else if (r.argonMemory || r.argonPasses || r.argonLanes) throw std::runtime_error("expected an Argon2id table");
    return p;
}
}
