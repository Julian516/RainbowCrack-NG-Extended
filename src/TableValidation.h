#pragma once
#include <algorithm>
#include "TableProfile.h"
#include "FileIntegrity.h"
#include "ChainWalkContext.h"

namespace mirage {
// An anonymous record file has no charset or declared count. Named .rt tables have both.
inline void validateTable(const std::string& path, bool ordered, const RunMetrics& run, bool anonymous = false) {
    namespace fs = std::filesystem;
    verifySeal(path);
    auto name = fs::path(path).filename().string();
    auto profile = readProfile(path,run);
    if (profile && name.substr(0,name.find('_')) == customRoutine) configuredProfile = profile;
    if (anonymous && !profile && name.find('#') == name.npos &&
        std::count(name.begin(),name.end(),'_') < 4) {
        verifyRecords(path,ordered);
        return;
    }
    int length{}, count{};
    if (!CChainWalkContext::SetupWithPathName(name,length,count) || length < 1 || count < 1 ||
        fs::file_size(path) != std::uint64_t(count)*16) throw std::runtime_error("invalid table descriptor or record count");
    auto space = CChainWalkContext::GetPlainSpaceTotal();
    verifyRecords(path,ordered,space);
    verifyBitmaps(path,space);
}
}
