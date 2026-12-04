// Persists Crivo configuration atomically via write-then-replace.
#include "core/ConfigStore.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <windows.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <thread>

namespace crivo {

using nlohmann::json;

ConfigStore::ConfigStore(std::string configPathUtf8)
    : path_(std::move(configPathUtf8)) {
    const unsigned hw = std::thread::hardware_concurrency();
    config_.maxThreads = hw > 0 ? std::clamp<uint32_t>(hw, 2u, 16u) : 4u;
}

bool ConfigStore::load() {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::filesystem::path file(text::toWide(path_));
    std::error_code ec;
    if (!std::filesystem::exists(file, ec)) {
        rebuildIndexesLocked();
        return saveLocked();
    }

    std::ifstream ifs(file, std::ios::binary);
    if (!ifs.is_open()) return false;

    try {
        json j;
        ifs >> j;

        const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
        config_.maxThreads = std::clamp<uint32_t>(j.value("maxThreads", config_.maxThreads), 1u, std::max(hw, 32u));
        const int sens = j.value("sensitivity", static_cast<int>(Sensitivity::Balanced));
        config_.sensitivity = (sens >= 0 && sens <= 2) ? static_cast<Sensitivity>(sens) : Sensitivity::Balanced;
        config_.maxDeepScanSizeMb = std::clamp<uint32_t>(j.value("maxDeepScanSizeMb", 64u), 4u, 512u);
        config_.skipTrustedSignedInBulkScan = j.value("skipTrustedSignedInBulkScan", true);
        config_.useCache = j.value("useCache", true);
        config_.scanAllExtensions = j.value("scanAllExtensions", false);
        config_.scanArchives = j.value("scanArchives", true);
        config_.watchdogEnabled = j.value("watchdogEnabled", false);
        config_.minimizeToTray = j.value("minimizeToTray", true);
        config_.trayNotifications = j.value("trayNotifications", true);
        config_.virusTotalApiKey = j.value("virusTotalApiKey", "");
        config_.malwareBazaarApiKey = j.value("malwareBazaarApiKey", "");

        config_.whitelistedHashes.clear();
        if (j.contains("whitelistedHashes") && j["whitelistedHashes"].is_array()) {
            for (const auto& item : j["whitelistedHashes"]) {
                const std::string hash = text::toLowerAscii(text::trim(item.value("sha256", "")));
                if (text::isValidSha256Hex(hash)) {
                    config_.whitelistedHashes.push_back({hash, item.value("label", ""), item.value("addedAtUnix", int64_t{0})});
                }
            }
        }

        config_.whitelistedFolders.clear();
        if (j.contains("whitelistedFolders") && j["whitelistedFolders"].is_array()) {
            for (const auto& item : j["whitelistedFolders"]) {
                const std::string folder = text::trim(item.value("path", ""));
                if (!folder.empty()) {
                    config_.whitelistedFolders.push_back({folder, item.value("addedAtUnix", int64_t{0})});
                }
            }
        }

        if (j.contains("lastScan") && j["lastScan"].is_object()) {
            const auto& ls = j["lastScan"];
            config_.hasLastScan = ls.value("hasLastScan", false);
            config_.lastScanUnix = ls.value("timestampUnix", int64_t{0});
            config_.lastScanScopeLabel = ls.value("scopeLabel", "");
            config_.lastScanFilesTotal = ls.value("filesTotal", uint64_t{0});
            config_.lastScanCacheHits = ls.value("cacheHits", uint64_t{0});
            config_.lastScanThreats = ls.value("threats", uint32_t{0});
            config_.lastScanSuspicious = ls.value("suspicious", uint32_t{0});
            config_.lastScanTools = ls.value("tools", uint32_t{0});
            config_.lastScanDurationSec = ls.value("durationSec", 0.0);
        }

        rebuildIndexesLocked();
        return true;
    } catch (const json::exception&) {
        rebuildIndexesLocked();
        return false;
    }
}

bool ConfigStore::save() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return saveLocked();
}

bool ConfigStore::saveLocked() const {
    const std::filesystem::path target(text::toWide(path_));
    std::error_code ec;
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
    }

    json hashes = json::array();
    for (const auto& h : config_.whitelistedHashes) {
        hashes.push_back({{"sha256", h.sha256}, {"label", h.label}, {"addedAtUnix", h.addedAtUnix}});
    }

    json folders = json::array();
    for (const auto& f : config_.whitelistedFolders) {
        folders.push_back({{"path", f.path}, {"addedAtUnix", f.addedAtUnix}});
    }

    json j = {
        {"maxThreads", config_.maxThreads},
        {"sensitivity", static_cast<int>(config_.sensitivity)},
        {"maxDeepScanSizeMb", config_.maxDeepScanSizeMb},
        {"skipTrustedSignedInBulkScan", config_.skipTrustedSignedInBulkScan},
        {"useCache", config_.useCache},
        {"scanAllExtensions", config_.scanAllExtensions},
        {"scanArchives", config_.scanArchives},
        {"watchdogEnabled", config_.watchdogEnabled},
        {"minimizeToTray", config_.minimizeToTray},
        {"trayNotifications", config_.trayNotifications},
        {"virusTotalApiKey", config_.virusTotalApiKey},
        {"malwareBazaarApiKey", config_.malwareBazaarApiKey},
        {"whitelistedHashes", std::move(hashes)},
        {"whitelistedFolders", std::move(folders)},
        {"lastScan", {
            {"hasLastScan", config_.hasLastScan},
            {"timestampUnix", config_.lastScanUnix},
            {"scopeLabel", config_.lastScanScopeLabel},
            {"filesTotal", config_.lastScanFilesTotal},
            {"cacheHits", config_.lastScanCacheHits},
            {"threats", config_.lastScanThreats},
            {"suspicious", config_.lastScanSuspicious},
            {"tools", config_.lastScanTools},
            {"durationSec", config_.lastScanDurationSec}
        }}
    };

    const std::wstring tmpPath = target.wstring() + L".tmp";
    {
        std::ofstream ofs(std::filesystem::path(tmpPath), std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        ofs << j.dump(2);
        ofs.flush();
        if (!ofs.good()) return false;
    }

    return MoveFileExW(tmpPath.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

void ConfigStore::rebuildIndexesLocked() {
    hashIndex_.clear();
    for (const auto& h : config_.whitelistedHashes) {
        hashIndex_.insert(text::toLowerAscii(h.sha256));
    }
    folderIndex_.clear();
    folderIndex_.reserve(config_.whitelistedFolders.size());
    for (const auto& f : config_.whitelistedFolders) {
        folderIndex_.push_back(winpath::normalizeLower(f.path));
    }
}

AppConfig ConfigStore::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_;
}

void ConfigStore::update(const AppConfig& next) {
    std::lock_guard<std::mutex> lock(mutex_);
    const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
    config_.maxThreads = std::clamp<uint32_t>(next.maxThreads, 1u, std::max(hw, 32u));
    config_.sensitivity = next.sensitivity;
    config_.maxDeepScanSizeMb = std::clamp<uint32_t>(next.maxDeepScanSizeMb, 4u, 512u);
    config_.skipTrustedSignedInBulkScan = next.skipTrustedSignedInBulkScan;
    config_.useCache = next.useCache;
    config_.scanAllExtensions = next.scanAllExtensions;
    config_.scanArchives = next.scanArchives;
    config_.watchdogEnabled = next.watchdogEnabled;
    config_.minimizeToTray = next.minimizeToTray;
    config_.trayNotifications = next.trayNotifications;
    config_.virusTotalApiKey = text::trim(next.virusTotalApiKey);
    config_.malwareBazaarApiKey = text::trim(next.malwareBazaarApiKey);
    saveLocked();
}

void ConfigStore::setWatchdogEnabled(bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_.watchdogEnabled = enabled;
    saveLocked();
}

void ConfigStore::recordLastScan(
    const std::string& scopeLabel,
    uint64_t filesTotal,
    uint64_t cacheHits,
    uint32_t threats,
    uint32_t suspicious,
    uint32_t tools,
    double durationSec) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_.hasLastScan = true;
    config_.lastScanUnix = text::nowUnixSeconds();
    config_.lastScanScopeLabel = scopeLabel;
    config_.lastScanFilesTotal = filesTotal;
    config_.lastScanCacheHits = cacheHits;
    config_.lastScanThreats = threats;
    config_.lastScanSuspicious = suspicious;
    config_.lastScanTools = tools;
    config_.lastScanDurationSec = durationSec;
    saveLocked();
}

bool ConfigStore::addWhitelistHash(const std::string& sha256, const std::string& label) {
    const std::string norm = text::toLowerAscii(text::trim(sha256));
    if (!text::isValidSha256Hex(norm)) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    if (hashIndex_.contains(norm)) return false;
    config_.whitelistedHashes.push_back({norm, text::trim(label), text::nowUnixSeconds()});
    rebuildIndexesLocked();
    return saveLocked();
}

bool ConfigStore::removeWhitelistHash(const std::string& sha256) {
    const std::string norm = text::toLowerAscii(text::trim(sha256));
    std::lock_guard<std::mutex> lock(mutex_);
    const size_t before = config_.whitelistedHashes.size();
    std::erase_if(config_.whitelistedHashes, [&](const WhitelistHashEntry& e) {
        return text::toLowerAscii(e.sha256) == norm;
    });
    if (config_.whitelistedHashes.size() == before) return false;
    rebuildIndexesLocked();
    return saveLocked();
}

bool ConfigStore::addWhitelistFolder(const std::string& folderPath) {
    const std::string trimmed = text::trim(folderPath);
    const std::string norm = winpath::normalizeLower(trimmed);
    if (norm.empty()) return false;

    std::lock_guard<std::mutex> lock(mutex_);
    if (std::find(folderIndex_.begin(), folderIndex_.end(), norm) != folderIndex_.end()) return false;
    config_.whitelistedFolders.push_back({trimmed, text::nowUnixSeconds()});
    rebuildIndexesLocked();
    return saveLocked();
}

bool ConfigStore::removeWhitelistFolder(const std::string& folderPath) {
    const std::string norm = winpath::normalizeLower(folderPath);
    std::lock_guard<std::mutex> lock(mutex_);
    const size_t before = config_.whitelistedFolders.size();
    std::erase_if(config_.whitelistedFolders, [&](const WhitelistFolderEntry& e) {
        return winpath::normalizeLower(e.path) == norm;
    });
    if (config_.whitelistedFolders.size() == before) return false;
    rebuildIndexesLocked();
    return saveLocked();
}

bool ConfigStore::isHashWhitelisted(const std::string& sha256Lower) const {
    if (sha256Lower.empty()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    return hashIndex_.contains(sha256Lower);
}

bool ConfigStore::isPathWhitelisted(const std::string& filePathUtf8) const {
    if (filePathUtf8.empty()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& folder : folderIndex_) {
        if (winpath::isInsideFolder(filePathUtf8, folder)) return true;
    }
    return false;
}

uint32_t ConfigStore::effectiveThreadCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (config_.maxThreads > 0) return config_.maxThreads;
    const unsigned hw = std::thread::hardware_concurrency();
    return hw > 0 ? hw : 4u;
}

} // namespace crivo
