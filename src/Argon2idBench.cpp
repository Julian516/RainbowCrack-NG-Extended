#include "Argon2idProfile.h"

#include <array>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <string_view>

namespace {

using Digest = std::array<unsigned char, mirage::digestBytes>;
using Clock = std::chrono::steady_clock;

struct BenchmarkCase {
    const char* name;
    mirage::Argon2idProfile profile;
    Digest expected;
};

// Independent reference digests for the synthetic input and the project test salt.
constexpr char input[] = "MIRAGE-benchmark";
constexpr BenchmarkCase cases[] = {
    {"baseline", mirage::baseline, {
        0xd5, 0xec, 0x79, 0xf2, 0x11, 0x70, 0xab, 0x8c, 0xb9, 0xf3, 0x8b, 0xc6, 0x75, 0x98, 0x68, 0x3f,
        0x0b, 0x16, 0x4a, 0x36, 0x8c, 0x3b, 0x8c, 0x9e, 0xb2, 0x28, 0xd1, 0x19, 0x00, 0x0c, 0x41, 0x3b}},
    {"mirage", mirage::campaign, {
        0x97, 0x2c, 0xf5, 0x79, 0xcc, 0x4a, 0xfd, 0xdf, 0xcd, 0xea, 0x5c, 0x42, 0xeb, 0x99, 0x30, 0x1e,
        0xfe, 0x4d, 0x7d, 0x90, 0xcd, 0x6d, 0x6e, 0xb8, 0x63, 0x2b, 0xa0, 0xa0, 0xeb, 0x64, 0x5a, 0xf4}}
};

bool run(const BenchmarkCase& test, int samples) {
    // Sample zero warms up the library and validates the fixture before recording data.
    for (long long sample = 0; sample <= samples; ++sample) {
        Digest actual{};
        const auto start = Clock::now();
        const int rc = test.profile.hash(input, sizeof(input) - 1, actual.data());
        const auto elapsed = Clock::now() - start;
        if (rc != ARGON2_OK) {
            std::fprintf(stderr, "%s: %s\n", test.name, argon2_error_message(rc));
            return false;
        }
        if (actual != test.expected) {
            std::fprintf(stderr, "%s: digest mismatch at sample %lld\n", test.name, sample);
            return false;
        }
        if (sample > 0) {
            const double ms = std::chrono::duration<double, std::milli>(elapsed).count();
            if (std::printf("%s,%u,%u,%u,%lld,%.6f\n", test.name, test.profile.memoryKiB,
                            test.profile.passes, test.profile.lanes, sample, ms) < 0 ||
                std::fflush(stdout) != 0) {
                std::perror("writing campaign CSV");
                return false;
            }
        }
    }
    return true;
}

void usage(FILE* out) {
    std::fputs("usage: argon2bench [baseline|mirage|all] [samples]\n"
               "Defaults: baseline, 5 measured hashes after one warm-up per profile.\n", out);
}

} // namespace

int main(int argc, char** argv) {
    const std::string_view selection = argc > 1 ? argv[1] : "baseline";
    if (argc == 2 && selection == "--help") {
        usage(stdout);
        return 0;
    }
    if (argc > 3 || (selection != "baseline" && selection != "mirage" && selection != "all")) {
        usage(stderr);
        return 2;
    }
    int samples = 5;
    if (argc == 3) {
        const std::string_view arg = argv[2];
        const auto end = arg.data() + arg.size();
        const auto parsed = std::from_chars(arg.data(), end, samples);
        if (parsed.ec != std::errc{} || parsed.ptr != end || samples < 1) {
            std::fputs("samples must be a positive integer\n", stderr);
            return 2;
        }
    }

    if (std::puts("profile,memory_kib,passes,lanes,sample,elapsed_ms") < 0) return 1;
    for (const auto& test : cases) {
        if ((selection == "all" || selection == test.name) && !run(test, samples)) return 1;
    }
    return 0;
}
