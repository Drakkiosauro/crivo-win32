// Exports a full Raio-X analysis result to JSON or Markdown.
#pragma once

#include "core/Types.hpp"
#include <string>

namespace crivo::report {

bool exportJson(const AnalysisResult& analysis, const std::string& outPathUtf8, std::string* outError = nullptr);
bool exportMarkdown(const AnalysisResult& analysis, const std::string& outPathUtf8, std::string* outError = nullptr);

} // namespace crivo::report
