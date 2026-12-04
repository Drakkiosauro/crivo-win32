// Async state bridge connecting Crivo views to core analyzers, scanners, monitors and tray.
#pragma once

#include "core/ConfigStore.hpp"
#include "core/Types.hpp"
#include "engine/FileAnalyzer.hpp"
#include "engine/RuleSet.hpp"
#include "monitor/FolderWatchdog.hpp"
#include "monitor/ProcessMonitor.hpp"
#include "quarantine/QuarantineManager.hpp"
#include "scanner/FileScanner.hpp"
#include "scanner/PersistenceScanner.hpp"
#include "scanner/ScanCache.hpp"
#include "ui/TextureLoader.hpp"
#include "ui/Theme.hpp"

#include <array>
#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace crivo::ui {

enum class NavTab : uint8_t {
    Overview = 0,
    Scanner,
    XRay,
    Processes,
    Persistence,
    Quarantine,
    Settings
};

enum class ToastTone : uint8_t { Info = 0, Success, Warning, Error };

struct Toast {
    std::string text;
    ToastTone tone = ToastTone::Info;
    double expiresAt = 0.0;
};

class AppController {
public:
    AppController();
    ~AppController();

    AppController(const AppController&) = delete;
    AppController& operator=(const AppController&) = delete;

    void tick();
    void setTrayBalloonHandler(std::function<void(const std::string&, const std::string&, bool)> fn);

    NavTab activeTab = NavTab::Overview;
    Fonts fonts;
    UiTextures textures;
    float dpi = 1.0f;
    void* hwnd = nullptr;

    void pushToast(std::string text, ToastTone tone = ToastTone::Info, double sec = 4.0);
    std::vector<Toast> copyToasts() const;

    // Scanner
    void startScan(ScanScope scope, const std::string& customTarget = {}, bool ignoreCache = false);
    const scanner::ScanProgress& scanProgress() const noexcept { return scanProg_; }
    const std::vector<AnalysisResult>& detections() const noexcept { return detections_; }
    const std::array<float, 60>& rateHistory() const noexcept { return rateHistory_; }

    // Raio-X + online lookup + export
    void inspectInXRay(const std::string& filePath, bool switchTab = true);
    bool isXRayBusy() const noexcept { return xrayBusy_.load(std::memory_order_relaxed); }
    bool hasXRay() const noexcept { return hasXRay_; }
    const AnalysisResult& xray() const noexcept { return xrayRes_; }
    const std::string& xrayTarget() const noexcept { return xrayPath_; }

    void runOnlineLookup(bool virusTotal);
    bool isLookupBusy() const noexcept { return lookupBusy_.load(std::memory_order_relaxed); }
    const OnlineLookupResult& lookupMalwareBazaar() const noexcept { return mbResult_; }
    const OnlineLookupResult& lookupVirusTotal() const noexcept { return vtResult_; }
    void exportCurrentXRay(bool asJson);

    // Live processes
    void refreshProcesses();
    bool isProcessesBusy() const noexcept { return procBusy_.load(std::memory_order_relaxed); }
    bool hasProcesses() const noexcept { return hasProcs_; }
    const monitor::ProcessSnapshot& processes() const noexcept { return procSnap_; }
    bool terminateProcess(uint32_t pid, const std::string& name);

    // Persistence
    void startPersistenceAudit();
    bool isPersistenceBusy() const noexcept { return persBusy_.load(std::memory_order_relaxed); }
    bool hasPersistence() const noexcept { return hasPers_; }
    int64_t persistenceTimestamp() const noexcept { return persUnix_; }
    const std::vector<PersistenceItem>& persistenceItems() const noexcept { return persItems_; }
    const std::vector<PersistenceBackup>& persistenceBackups() const noexcept { return persBackups_; }
    void refreshPersistenceBackups();
    void remediatePersistence(const PersistenceItem& item);
    void restorePersistenceBackup(const std::string& id);
    void deletePersistenceBackup(const std::string& id);

    // Watchdog
    void setWatchdog(bool enable);
    bool isWatchdogRunning() const noexcept { return watchdog_.isRunning(); }
    const std::vector<WatchdogEvent>& watchdogEvents() const noexcept { return wdEvents_; }

    // Quarantine, whitelist, rules, cache
    bool quarantineAnalysis(const AnalysisResult& a);
    bool quarantineRawFile(const std::string& path, const std::string& reason);
    bool restoreQuarantined(const std::string& id, bool alsoWhitelist = false);
    bool deleteQuarantined(const std::string& id);
    bool whitelistHash(const std::string& sha, const std::string& label, const std::string& optionalPath = {});
    bool whitelistFolder(const std::string& folder);
    void reloadRules();
    void refreshCacheStats();
    const scanner::CacheStats& cacheStats() const noexcept { return cacheStats_; }

    // Native Windows dialogs
    std::string pickFolder(const char* titleUtf8) const;
    std::string pickFile(const char* titleUtf8) const;
    std::string pickSaveFile(const char* titleUtf8, const std::string& defaultName, bool json) const;
    void copyToClipboard(const std::string& textUtf8);

    ConfigStore& config() noexcept { return config_; }
    engine::RuleSet& rules() noexcept { return rules_; }
    scanner::ScanCache& cache() noexcept { return cache_; }
    scanner::FileScanner& scanner() noexcept { return scanner_; }
    quarantine::QuarantineManager& quarantine() noexcept { return quarantine_; }
    monitor::FolderWatchdog& watchdog() noexcept { return watchdog_; }

    // Per-view transient UI filters and modal state
    int scanScopeIdx = 0; // 0=Quick, 1=Critical, 2=Full, 3=Custom
    char customFolderBuf[1024]{};
    bool scanIgnoreCache = false;
    int scanFilterIdx = 0;
    char scanSearchBuf[256]{};

    char xrayImportSearch[128]{};
    bool xrayOnlySensitiveImports = true;

    int procFilterIdx = 0; // 0=Todos, 1=Com rede, 2=Sem assinatura, 3=Alertas
    char procSearchBuf[128]{};
    uint32_t selectedPid = 0;
    uint32_t pendingKillPid = 0;
    std::string pendingKillName;
    bool openKillModal = false;

    int persSubTab = 0; // 0=Entradas, 1=Backups
    int persSourceFilter = 0; // 0=Todos, 1=Run/RunOnce, 2=Startup, 3=Tarefas, 4=Servicos, 5=Winlogon/IFEO/WMI
    bool persOnlyFlagged = false;
    char persSearchBuf[128]{};

    std::string selectedQuarantineId;
    std::string pendingDelQuarId;
    std::string pendingDelQuarName;
    bool openDelQuarModal = false;

    int settingsSubTab = 0; // 0=Geral, 1=Whitelist, 2=Regras, 3=Online, 4=Windows
    char wlHashBuf[128]{};
    char wlHashLabelBuf[128]{};
    char wlFolderBuf[1024]{};
    char vtKeyBuf[160]{};
    char mbKeyBuf[160]{};
    bool contextMenuInstalled = false;

private:
    std::string dataDir_;
    ConfigStore config_;
    engine::RuleSet rules_;
    scanner::ScanCache cache_;
    engine::FileAnalyzer analyzer_;
    quarantine::QuarantineManager quarantine_;
    scanner::FileScanner scanner_;
    scanner::PersistenceScanner persistence_;
    monitor::ProcessMonitor procMonitor_;
    monitor::FolderWatchdog watchdog_;

    scanner::ScanProgress scanProg_;
    uint64_t lastDetVer_ = UINT64_MAX;
    std::vector<AnalysisResult> detections_;
    std::array<float, 60> rateHistory_{};
    double lastRateSampleTime_ = -1.0;
    bool prevScanRunning_ = false;

    scanner::CacheStats cacheStats_;
    double lastCacheRefresh_ = -10.0;

    std::thread xrayThread_;
    std::atomic<bool> xrayBusy_{false}, xrayReady_{false};
    std::mutex xrayMutex_;
    std::string xrayPath_;
    AnalysisResult xrayIncoming_, xrayRes_;
    bool hasXRay_ = false;

    std::thread lookupThread_;
    std::atomic<bool> lookupBusy_{false}, lookupReady_{false};
    std::mutex lookupMutex_;
    OnlineLookupResult lookupIncoming_, mbResult_, vtResult_;

    std::thread procThread_;
    std::atomic<bool> procBusy_{false}, procReady_{false};
    std::mutex procMutex_;
    monitor::ProcessSnapshot procIncoming_, procSnap_;
    bool hasProcs_ = false;

    std::thread persThread_;
    std::atomic<bool> persBusy_{false}, persReady_{false}, persCancel_{false};
    std::mutex persMutex_;
    std::vector<PersistenceItem> persIncoming_, persItems_;
    std::vector<PersistenceBackup> persBackups_;
    bool hasPers_ = false;
    int64_t persUnix_ = 0;

    uint64_t lastWdVer_ = UINT64_MAX;
    std::vector<WatchdogEvent> wdEvents_;
    std::function<void(const std::string&, const std::string&, bool)> trayBalloonFn_;
    std::mutex balloonMutex_;

    mutable std::mutex toastMutex_;
    std::vector<Toast> toasts_;
};

} // namespace crivo::ui
