#pragma once
#include "RunMetrics.h"
#include <functional>
#include <vector>

namespace mirage {
using EvaluateBatch = std::function<std::vector<unsigned char>(const std::vector<std::string>&)>;
int readCorpus(const std::string& path, const std::vector<std::string>& tables,
               RunMetrics& run, const EvaluateBatch& evaluate = {});
}
