// Thread-safe JSON store for settings, API keys, whitelist entries and last-scan metadata.
#pragma once

#include "core/Types.hpp"

#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace crivo {

class ConfigStore {
public:
    explicit ConfigStore(std::string configPathUtf8);

    bool load();
    bool save() const;

    AppConfig snapshot() const;
    void update(const AppConfig& next);
    void setWatchdogEnabled(bool enabled);

    void recordLastScan(
        const std::string& scopeLabel,
        uint64_t filesTotal,
        uint64_t cacheHits,
        uint32_t threats,
        uint32_t suspicious,
        uint32_t tools,
        double durationSec);

    bool addWhitelistHash(const std::string& sha256, const std::string& label);
    bool removeWhitelistHash(const std::string& sha256);

    bool addWhitelistFolder(const std::string& folderPath);
    bool removeWhitelistFolder(const std::string& folderPath);

    bool isHashWhitelisted(const std::string& sha256Lower) const;
    bool isPathWhitelisted(const std::string& filePathUtf8) const;

    uint32_t effectiveThreadCount() const;
    const std::string& path() const noexcept { return path_; }

private:
    void rebuildIndexesLocked();
    bool saveLocked() const;

    std::string path_;
    mutable std::mutex mutex_;
    AppConfig config_;
    std::unordered_set<std::string> hashIndex_;
    std::vector<std::string> folderIndex_;
};

} // namespace crivo
