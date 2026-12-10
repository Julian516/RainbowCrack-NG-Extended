#pragma once
#include <algorithm>
#include "TableProfile.h"
#include "FileIntegrity.h"
#include "ChainWalkContext.h"

namespace mirage {
// An anonymous record file has no charset or declared count. Named .rt tables have both.
inline void validateTable(const std::string& path, bool ordered, const RunMetrics& run, bool anonymous = false) {
    namespace fs = std::filesystem;
    auto name = fs::path(path).filename().string();
    // Anonymous files have no descriptor to load a charset from: the seal (if
    // any) is checked without a loaded alphabet, then records are verified.
    if (anonymous && name.find('#') == name.npos &&
        std::count(name.begin(),name.end(),'_') < 4) {
        verifySeal(path);
        verifyRecords(path,ordered);
        return;
    }
    // readProfile installs the custom routine before the descriptor lookup.
    auto profile = readProfile(path,run);
    if (profile && name.substr(0,name.find('_')) == customRoutine) configuredProfile = profile;
    int length{}, count{};
    // Load the descriptor and charset: the seal check for v3 tables must
    // compare the recorded alphabet against the one just loaded for this table.
    if (!CChainWalkContext::SetupWithPathName(name,length,count)) {
        if (!fs::exists("charset.txt"))
            throw std::runtime_error("charset.txt is missing or unreadable");
        throw std::runtime_error("invalid table descriptor or record count");
    }
    if (length < 1 || count < 1 || fs::file_size(path) != std::uint64_t(count)*16)
        throw std::runtime_error("invalid table descriptor or record count");
    verifySeal(path, false, CChainWalkContext::GetPlainCharsetFingerprint());
    auto space = CChainWalkContext::GetPlainSpaceTotal();
    verifyRecords(path,ordered,space);
    verifyBitmaps(path,space);
}
}
