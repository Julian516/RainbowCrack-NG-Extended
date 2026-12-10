#pragma once
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>
#include <openssl/evp.h>

namespace mirage {
class FileLock {
    std::FILE* file;
public:
    explicit FileLock(const std::filesystem::path&);
    ~FileLock();
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
};
class Digest {
    EVP_MD_CTX* ctx;
public:
    Digest();
    ~Digest();
    Digest(const Digest&) = delete;
    Digest& operator=(const Digest&) = delete;
    void add(const void*, size_t);
    std::string hex() const;
};
void hashPrefix(Digest&, const std::filesystem::path&, std::uint64_t bytes);
std::string fingerprint(const std::filesystem::path&);
void atomicText(const std::filesystem::path&, const std::string&);
std::string smallText(const std::filesystem::path&);
std::string tableSeal(const std::filesystem::path&);
void verifySeal(const std::filesystem::path&);
void verifySeal(const std::filesystem::path&, bool finishTransition);
void sealTable(const std::filesystem::path&);
void publishCoverage(const std::filesystem::path&, std::string_view visited, std::string_view hashed,
                     bool extendingSeal);
void verifyRecords(const std::filesystem::path&, bool ordered, std::uint64_t space = 0);
struct BitmapCounts { std::uint64_t visited = 0, hashed = 0; };
void verifyBitmaps(const std::filesystem::path&, std::uint64_t space, BitmapCounts* counts = nullptr);
}
