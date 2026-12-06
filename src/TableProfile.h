#pragma once

#include "Argon2idProfile.h"
#include "RunMetrics.h"
#include <optional>

namespace mirage {
inline constexpr char customRoutine[] = "argon2id";
// Installed before starting computational threads, and only in generation or known-corpus evaluation.
inline std::optional<Argon2idProfile> configuredProfile;
std::optional<Argon2idProfile> generationProfile(const std::string& algorithm, const RunMetrics&);
void recordProfile(const std::string& table, const std::string& algorithm, Argon2idProfile);
std::optional<Argon2idProfile> readProfile(const std::string& table, const RunMetrics&);
void describeProfile(RunMetrics&, Argon2idProfile);
}
