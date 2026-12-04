// External JSON / YARA-lite rule loader supporting text (ASCII + UTF-16LE) and wildcard hex patterns.
#pragma once

#include "core/Types.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace crivo::engine {

struct RuleSummary {
    std::string id;
    std::string name;
    std::string family;
    std::string description;
    std::string sourceFile;
    int weight = 0;
    size_t termCount = 0;
    uint32_t minMatches = 1;
    bool enabled = true;
};

struct RuleLoadStats {
    size_t filesLoaded = 0;
    size_t rulesActive = 0;
    std::vector<std::string> errors;
};

class RuleSet {
public:
    explicit RuleSet(std::string rulesDirUtf8);

    // Creates default_rules.json on first launch if the folder has no .json files.
    void ensureDefaultPack() const;
    RuleLoadStats reload();

    std::vector<RuleHit> match(const uint8_t* data, size_t size, const std::string& extensionLower) const;
    std::vector<RuleSummary> listRules() const;
    RuleLoadStats stats() const;
    const std::string& directory() const noexcept { return rulesDir_; }

private:
    struct HexPattern {
        std::string label;
        std::vector<int16_t> bytes; // -1 represents wildcard "??"
    };

    struct CompiledRule {
        std::string id;
        std::string name;
        std::string family;
        std::string description;
        std::string sourceFile;
        int weight = 20;
        SignalClass signalClass = SignalClass::MaliciousIntent;
        bool matchAll = false;
        uint32_t minMatches = 1;
        bool enabled = true;
        std::vector<std::string> extensions;
        std::vector<std::string> textTermsLower;
        std::vector<HexPattern> hexTerms;
    };

    std::string rulesDir_;
    mutable std::mutex mutex_;
    std::vector<CompiledRule> rules_;
    RuleLoadStats lastStats_;
};

} // namespace crivo::engine
