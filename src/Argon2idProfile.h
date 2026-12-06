#ifndef MIRAGE_ARGON2ID_PROFILE_H
#define MIRAGE_ARGON2ID_PROFILE_H

#include <argon2.h>
#include <cstddef>
#include <cstdint>

namespace mirage {

constexpr std::size_t digestBytes = 32;

inline constexpr char projectSalt[] = "MIRAGE-TEST-0001";

struct Argon2idProfile {
    std::uint32_t memoryKiB;
    std::uint32_t passes;
    std::uint32_t lanes;

    int hash(const void* input, std::size_t length, unsigned char* digest) const {
        return argon2id_hash_raw(passes, memoryKiB, lanes, input, length,
                                 projectSalt, sizeof(projectSalt) - 1, digest, digestBytes);
    }
};

inline bool operator==(Argon2idProfile a, Argon2idProfile b) {
    return a.memoryKiB == b.memoryKiB && a.passes == b.passes && a.lanes == b.lanes;
}

constexpr Argon2idProfile baseline{4096, 2, 1};
constexpr Argon2idProfile campaign{262144, 6, 1};
constexpr char campaignRoutine[] = "argon2idm256t6p1";

} // namespace mirage

#endif
