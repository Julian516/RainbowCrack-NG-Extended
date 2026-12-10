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
void verifySeal(const std::filesystem::path&, bool finishTransition, const std::string& loadedCharsetFingerprint);
void sealTable(const std::filesystem::path&);
// Generation identity: the range start and the fingerprint of the alphabet
// actually loaded are persisted before the first table write and verified on
// every resume, so a forged suffix or a charset changed mid-generation can
// never certify a foreign table.
inline constexpr char paramsHeader[] = "rcng-params-v1";
void writeParams(const std::filesystem::path& table, std::uint64_t startChain, const std::string& charsetFingerprint);
bool readParams(const std::filesystem::path& table, std::string& startChain, std::string& charsetFingerprint);
void sealTable(const std::filesystem::path&, std::uint64_t startChain, const std::string& charsetFingerprint);
// Deterministic chain starts: generationSeed is part of the table format.
inline constexpr std::uint64_t generationSeed = 20261118ULL;
std::uint64_t deterministicStart(std::uint64_t chainId, std::uint64_t seed, std::uint64_t space);
// Ground-truth range check: every record start must be the deterministic image
// of (startChain + record position).
void verifyStarts(const std::filesystem::path&, std::uint64_t startChain, std::uint64_t space);
void publishCoverage(const std::filesystem::path&, std::string_view visited, std::string_view hashed,
                     bool extendingSeal);
void verifyRecords(const std::filesystem::path&, bool ordered, std::uint64_t space = 0);
struct BitmapCounts { std::uint64_t visited = 0, hashed = 0; };
void verifyBitmaps(const std::filesystem::path&, std::uint64_t space, BitmapCounts* counts = nullptr);
}
