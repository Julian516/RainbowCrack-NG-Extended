#include "FileIntegrity.h"
#include "Public.h"
#include <algorithm>
#include <array>
#include <bitset>
#include <fstream>
#include <memory>
#include <stdexcept>
#ifdef _WIN32
#include <windows.h>
#include <share.h>
#else
#include <sys/file.h>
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
void atomicText(const fs::path& path, const std::string& data) {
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
    ok = std::fclose(f) == 0 && ok;
#ifdef _WIN32
    if (ok && MoveFileExW(fs::path(tmp).c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING)) return;
#else
    if (ok && std::rename(tmp.c_str(),path.c_str()) == 0) return;
#endif
    std::remove(tmp.c_str());
    throw std::runtime_error("cannot publish " + path.string());
}
std::string smallText(const fs::path& path) {
    std::ifstream in(path,std::ios::binary);
    std::array<char,4096> buf;
    in.read(buf.data(),buf.size());
    if (!in.eof() || in.bad()) throw std::runtime_error("invalid manifest: " + path.string());
    return {buf.data(),static_cast<size_t>(in.gcount())};
}
std::string tableSeal(const fs::path& table) {
    std::string data = "rt-seal-v1\n" + fingerprint(table) + "\n";
    const auto name = table.filename().string();
    auto descriptorEnd = name.find('_');
    for (int i = 1; i < 4 && descriptorEnd != name.npos; ++i)
        descriptorEnd = name.find('_',descriptorEnd+1);
    // The suffix is a user label; the preceding four fields determine table semantics.
    if (descriptorEnd != name.npos) data += "descriptor="+name.substr(0,descriptorEnd)+"\n";
    for (auto ext : {".argon2",".coverage.bin",".hashed-coverage.bin"}) {
        fs::path path = table.string() + ext;
        data += fs::exists(path) ? fingerprint(path) : "-";
        data += '\n';
    }
    return data;
}
void verifySeal(const fs::path& table) {
    auto path = table.string() + ".integrity";
    if (!fs::exists(path)) return;
    auto recorded = smallText(path), actual = tableSeal(table);
    const auto at = recorded.find("or\n");
    if (recorded == actual || (at != std::string::npos &&
        (recorded.substr(0,at) == actual || recorded.substr(at+3) == actual))) return;
    throw std::runtime_error("table or sidecar checksum mismatch: " + table.string());
}
void sealTable(const fs::path& table) { atomicText(table.string()+".integrity",tableSeal(table)); }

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
