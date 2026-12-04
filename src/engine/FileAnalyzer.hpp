// Orchestrates Stage 1 triage (hash, whitelist, Authenticode, MOTW) and Stage 2 deep analysis.
#pragma once

#include "core/ConfigStore.hpp"
#include "core/Types.hpp"
#include "engine/RuleSet.hpp"

#include <cstddef>
#include <string>

namespace crivo::engine {

struct AnalyzeOptions {
    bool forceDeep = false;
    bool ignoreWhitelist = false;
    bool skipTrustedSigned = true;
    bool verifySignature = true;
    bool scanArchives = true;
    bool computeEntropyProfile = false;
    size_t maxDeepScanBytes = 64u * 1024u * 1024u;
    Sensitivity sensitivity = Sensitivity::Balanced;
};

class FileAnalyzer {
public:
    FileAnalyzer(ConfigStore& config, const RuleSet* rules = nullptr);

    AnalysisResult analyzeFile(const std::string& filePathUtf8, const AnalyzeOptions& options) const;
    AnalysisResult analyzeDeep(const std::string& filePathUtf8) const;

private:
    ConfigStore& config_;
    const RuleSet* rules_;
};

} // namespace crivo::engine
