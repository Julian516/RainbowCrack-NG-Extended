#include "FileIntegrity.h"
#include "Public.h"
#include <algorithm>
#include <array>
#include <bitset>
#include <fstream>
#include <memory>
#include <numeric>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#include <windows.h>
#include <share.h>
#else
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace mirage {
namespace fs = std::filesystem;
FileLock::FileLock(const fs::path& path) {
#ifdef _WIN32
    file = _wfsopen(path.c_str(),L"ab",_SH_DENYRW);
#else
    file = std::fopen(path.c_str(),"ab");
    if (file && flock(fileno(file),LOCK_EX|LOCK_NB)) {
        std::fclose(file);
        file = nullptr;
    }
#endif
    if (!file) throw std::runtime_error("cannot lock " + path.string());
}
FileLock::~FileLock() { std::fclose(file); }

Digest::Digest() : ctx(EVP_MD_CTX_new()) {
    if (!ctx || !EVP_DigestInit_ex(ctx,EVP_sha256(),nullptr)) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("cannot initialize SHA-256");
    }
}
Digest::~Digest() { EVP_MD_CTX_free(ctx); }
void Digest::add(const void* data, size_t n) {
    if (!EVP_DigestUpdate(ctx,data,n)) throw std::runtime_error("digest update failed");
}
std::string Digest::hex() const {
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> copy(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    unsigned char bytes[EVP_MAX_MD_SIZE]; unsigned len = 0;
    if (!copy || !EVP_MD_CTX_copy_ex(copy.get(),ctx) || !EVP_DigestFinal_ex(copy.get(),bytes,&len) || len != 32)
        throw std::runtime_error("digest finalization failed");
    return HexToStr(bytes,len);
}
void hashPrefix(Digest& d, const fs::path& path, std::uint64_t n) {
    std::ifstream in(path,std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path.string());
    std::array<char,65536> buf;
    while (n) {
        size_t count = static_cast<size_t>(std::min<std::uint64_t>(n,buf.size()));
        if (!in.read(buf.data(),count)) throw std::runtime_error("incomplete read: " + path.string());
        d.add(buf.data(),count);
        n -= count;
    }
}
std::string fingerprint(const fs::path& p) {
    Digest d;
    hashPrefix(d,p,fs::file_size(p));
    return d.hex();
}
static void fsyncParentDirectory(const fs::path& path) {
#ifndef _WIN32
    // A rename is not durable until the parent directory entry is committed.
    int dir = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY);
    if (dir != -1) { ::fsync(dir); ::close(dir); }
#else
    (void)path;
#endif
}

static void atomicWrite(const fs::path& path, std::string_view data) {
#ifdef _WIN32
    auto pid = GetCurrentProcessId();
#else
    auto pid = getpid();
#endif
    std::string tmp;
    unsigned seq = 0;
    FILE* f;
    do {
        tmp = path.string() + ".tmp." + std::to_string(pid) + "." + std::to_string(seq++);
        f = std::fopen(tmp.c_str(),"wbx");
    } while (!f && errno == EEXIST);
    if (!f) throw std::runtime_error("cannot create temporary file for " + path.string());
    bool ok = std::fwrite(data.data(),1,data.size(),f) == data.size();
#ifndef _WIN32
    if (ok && std::fflush(f) != 0) ok = false;
    if (ok && fsync(fileno(f)) != 0) ok = false;
#endif
    ok = std::fclose(f) == 0 && ok;
#ifdef _WIN32
    if (ok && MoveFileExW(fs::path(tmp).c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING)) { return; }
#else
    if (ok && std::rename(tmp.c_str(),path.c_str()) == 0) { fsyncParentDirectory(path); return; }
#endif
    std::remove(tmp.c_str());
    throw std::runtime_error("cannot publish " + path.string());
}
void atomicText(const fs::path& path, const std::string& data) { atomicWrite(path, data); }
std::string smallText(const fs::path& path) {
    std::ifstream in(path,std::ios::binary);
    std::array<char,4096> buf;
    in.read(buf.data(),buf.size());
    if (!in.eof() || in.bad()) throw std::runtime_error("invalid manifest: " + path.string());
    return {buf.data(),static_cast<size_t>(in.gcount())};
}
static std::string digestOrDash(const fs::path& path) {
    return fs::exists(path) ? fingerprint(path) : "-";
}
static std::string descriptorOf(const fs::path& table) {
    const auto name = table.filename().string();
    auto descriptorEnd = name.find('_');
    for (int i = 1; i < 4 && descriptorEnd != name.npos; ++i)
        descriptorEnd = name.find('_',descriptorEnd+1);
    // The suffix is a user label; the preceding four fields determine table semantics.
    return descriptorEnd != name.npos ? name.substr(0,descriptorEnd) : std::string{};
}
static std::string charsetFingerprint() {
    // charset.txt is an input the seal must pin: a changed charset silently
    // invalidates every chain. Absence at seal time stays "-".
    const fs::path p("charset.txt");
    return fs::exists(p) ? fingerprint(p) : "-";
}
static std::string sealPrefixV1(const fs::path& table) {
    std::string data = "rt-seal-v1\n" + fingerprint(table) + "\n";
    const auto descriptor = descriptorOf(table);
    if (!descriptor.empty()) data += "descriptor="+descriptor+"\n";
    return data + digestOrDash(table.string() + ".argon2") + '\n';
}
static std::string sealPrefix(const fs::path& table) {
    std::string data = "rt-seal-v2\n" + fingerprint(table) + "\n";
    const auto descriptor = descriptorOf(table);
    if (!descriptor.empty()) data += "descriptor="+descriptor+"\n";
    data += "charset=" + charsetFingerprint() + "\n";
    return data + digestOrDash(table.string() + ".argon2") + '\n';
}
static std::string sealPrefixV3(const fs::path& table, const std::string& startChain,
                                const std::string& charsetFingerprint) {
    std::string data = "rt-seal-v3\n" + fingerprint(table) + "\n";
    const auto descriptor = descriptorOf(table);
    if (!descriptor.empty()) data += "descriptor="+descriptor+"\n";
    data += "start=" + startChain + "\n";
    data += "charset=" + charsetFingerprint + "\n";
    return data + digestOrDash(table.string() + ".argon2") + '\n';
}
static std::string tableSealV1(const fs::path& table) {
    return sealPrefixV1(table) + digestOrDash(table.string() + ".coverage.bin") + '\n' +
           digestOrDash(table.string() + ".hashed-coverage.bin") + '\n';
}
std::string tableSeal(const fs::path& table) {
    return sealPrefix(table) + digestOrDash(table.string() + ".coverage.bin") + '\n' +
           digestOrDash(table.string() + ".hashed-coverage.bin") + '\n';
}
static std::string tableSealV3(const fs::path& table, const std::string& startChain,
                               const std::string& charsetFingerprint) {
    return sealPrefixV3(table, startChain, charsetFingerprint) +
           digestOrDash(table.string() + ".coverage.bin") + '\n' +
           digestOrDash(table.string() + ".hashed-coverage.bin") + '\n';
}
// v1 seals predate the charset pin and must keep verifying.
void verifySeal(const fs::path& table) { verifySeal(table, false, {}); }
void verifySeal(const fs::path& table, bool finishTransition) { verifySeal(table, finishTransition, {}); }
void verifySeal(const fs::path& table, bool finishTransition, const std::string& loadedCharsetFingerprint) {
    auto path = table.string() + ".integrity";
    if (!fs::exists(path)) return;
    auto recorded = smallText(path);
    // Compute only the seal for the recorded version: hashing the whole table
    // once per candidate was wasteful for large v1 tables.
    std::string actual;
    if (recorded.rfind("rt-seal-v3\n", 0) == 0) {
        std::string start, charset;
        if (!readParams(table, start, charset))
            throw std::runtime_error("generation parameters missing for " + table.string());
        // The reader walks with the alphabet it just loaded: it must match the
        // alphabet recorded before the first write, whatever charset.txt says now.
        if (!loadedCharsetFingerprint.empty() && charset != loadedCharsetFingerprint)
            throw std::runtime_error("charset.txt differs from the sealed charset of " + table.string());
        actual = tableSealV3(table, start, charset);
    } else if (recorded.rfind("rt-seal-v2\n", 0) == 0) {
        actual = tableSeal(table);
    } else {
        actual = tableSealV1(table);
    }
    if (recorded == actual) return;
    const auto at = recorded.find("or\n");
    if (at != std::string::npos && (recorded.substr(0,at) == actual ||
                                    recorded.substr(at+3) == actual)) {
        if (finishTransition) atomicText(path, actual);
        return;
    }
    // Distinguish the common operational failure: the charset changed between
    // generation and use, which invalidates every chain in the table.
    auto strip = [](std::string s) {
        for (const char* key : {"charset=", "start="}) {
            const auto start = s.find(key);
            const auto end = s.find('\n', start);
            if (start != std::string::npos && end != std::string::npos)
                s.erase(start, end - start + 1);
        }
        return s;
    };
    if (strip(recorded) == strip(actual))
        throw std::runtime_error("charset.txt differs from the sealed charset of " + table.string());
    throw std::runtime_error("table or sidecar checksum mismatch: " + table.string());
}
void sealTable(const fs::path& table) { atomicText(table.string()+".integrity",tableSeal(table)); }
void sealTable(const fs::path& table, std::uint64_t startChain, const std::string& charsetFingerprint) {
    atomicText(table.string()+".integrity",
               tableSealV3(table, std::to_string(startChain), charsetFingerprint));
}

void writeParams(const fs::path& table, std::uint64_t startChain, const std::string& charsetFingerprint) {
    atomicText(table.string()+".params", std::string(paramsHeader) + "\nstart=" +
               std::to_string(startChain) + "\ncharset=" + charsetFingerprint + "\n");
}
bool readParams(const fs::path& table, std::string& startChain, std::string& charsetFingerprint) {
    auto path = table.string() + ".params";
    if (!fs::exists(path)) return false;
    auto data = smallText(path);
    std::istringstream lines(data);
    std::string line;
    if (!std::getline(lines, line) || line != paramsHeader)
        throw std::runtime_error("invalid generation parameters: " + path);
    bool hasStart = false, hasCharset = false;
    while (std::getline(lines, line)) {
        if (line.rfind("start=", 0) == 0) { startChain = line.substr(6); hasStart = true; }
        else if (line.rfind("charset=", 0) == 0) { charsetFingerprint = line.substr(8); hasCharset = true; }
    }
    if (!hasStart || !hasCharset)
        throw std::runtime_error("invalid generation parameters: " + path);
    return true;
}

std::uint64_t deterministicStart(std::uint64_t chainId, std::uint64_t seed, std::uint64_t space) {
    if (space == 1 && chainId == 0) return 0;
    if (space == 0 || chainId >= space)
        throw std::out_of_range("Invalid chain index");

    std::uint64_t offset = seed % space;
    std::uint64_t stride = (seed % (space - 1)) + 1;

    while (std::gcd(stride, space) != 1) {
        stride = stride % (space - 1) + 1;
    }

    return static_cast<std::uint64_t>(
        (static_cast<__uint128_t>(chainId) * stride + offset) % space);
}

void verifyStarts(const fs::path& table, std::uint64_t startChain, std::uint64_t space) {
    std::ifstream in(table, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read table " + table.string());
    RainbowChain record{};
    std::uint64_t i = 0;
    while (in.read(reinterpret_cast<char*>(&record), sizeof(record))) {
        if (record.nIndexS != deterministicStart(startChain + i, generationSeed, space))
            throw std::runtime_error("table range does not match start-chain " +
                                     std::to_string(startChain) + " (record " + std::to_string(i) + ")");
        ++i;
    }
    if (!in.eof()) throw std::runtime_error("incomplete table read: " + table.string());
}

void publishCoverage(const fs::path& table, std::string_view visited, std::string_view hashed,
                     bool extendingSeal) {
    const auto visitedPath = table.string() + ".coverage.bin";
    const auto hashedPath = table.string() + ".hashed-coverage.bin";
    if (!extendingSeal) {
        atomicWrite(visitedPath, visited);
        atomicWrite(hashedPath, hashed);
        return;
    }
    // When adding coverage to a verified table, each rename must leave a state
    // accepted by its existing readers, even if the process dies between renames.
    const auto manifest = table.string() + ".integrity";
    const auto prefix = sealPrefix(table);
    const auto oldHashed = digestOrDash(hashedPath) + '\n';
    const auto before = prefix + digestOrDash(visitedPath) + '\n' + oldHashed;
    Digest v, h;
    v.add(visited.data(), visited.size());
    h.add(hashed.data(), hashed.size());
    const auto withVisited = prefix + v.hex() + '\n';
    const auto middle = withVisited + oldHashed;
    const auto after = withVisited + h.hex() + '\n';
    atomicText(manifest, before + "or\n" + middle);
    atomicWrite(visitedPath, visited);
    atomicText(manifest, middle + "or\n" + after);
    atomicWrite(hashedPath, hashed);
}

void verifyRecords(const fs::path& table, bool ordered, std::uint64_t space) {
    auto bytes = fs::file_size(table);
    if (bytes % sizeof(RainbowChain)) throw std::runtime_error("partial table record");
    std::ifstream in(table,std::ios::binary);
    if (!in) throw std::runtime_error("cannot read table");
    std::array<RainbowChain,2048> buf;
    std::uint64_t previous = 0;
    while (bytes) {
        auto n = static_cast<size_t>(std::min<std::uint64_t>(bytes,sizeof(buf)));
        if (!in.read(reinterpret_cast<char*>(buf.data()),n)) throw std::runtime_error("incomplete table read");
        for (size_t i = 0; i < n/sizeof(RainbowChain); ++i) {
            auto record = buf[i];
            if (space && (record.nIndexS >= space || record.nIndexE >= space)) throw std::runtime_error("index outside charset space");
            if (ordered && record.nIndexE < previous) throw std::runtime_error("table endpoints out of order");
            previous = record.nIndexE;
        }
        bytes -= n;
    }
}
void verifyBitmaps(const fs::path& table, std::uint64_t space, BitmapCounts* counts) {
    fs::path visited = table.string()+".coverage.bin", hashed = table.string()+".hashed-coverage.bin";
    if (!fs::exists(visited) && !fs::exists(hashed)) return;
    auto size = space/8 + (space%8 != 0);
    if (!fs::exists(visited) || fs::file_size(visited) != size ||
        (fs::exists(hashed) && fs::file_size(hashed) != size)) throw std::runtime_error("bitmap length mismatch");
    std::ifstream v(visited,std::ios::binary), h(hashed,std::ios::binary);
    bool hasHash = fs::exists(hashed);
    std::array<unsigned char,32768> vb{}, hb{};
    while (size) {
        auto n = static_cast<size_t>(std::min<std::uint64_t>(size,vb.size()));
        if (!v.read(reinterpret_cast<char*>(vb.data()),n) || (hasHash && !h.read(reinterpret_cast<char*>(hb.data()),n)))
            throw std::runtime_error("incomplete bitmap read");
        for (size_t i = 0; i < n; ++i) {
            if (hb[i] & ~vb[i]) throw std::runtime_error("hashed bitmap is not a subset of visited bitmap");
            if (counts) {
                counts->visited += std::bitset<8>(vb[i]).count();
                counts->hashed += std::bitset<8>(hb[i]).count();
            }
        }
        size -= n;
        if (!size && space%8 && (vb[n-1] >> (space%8))) throw std::runtime_error("nonzero bitmap padding");
    }
}
}
