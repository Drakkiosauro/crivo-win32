// Iterative native FindFirstFileExW scanner backed by ThreadPool and ScanCache.
#pragma once

#include "core/ConfigStore.hpp"
#include "core/Types.hpp"
#include "engine/FileAnalyzer.hpp"
#include "scanner/ScanCache.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace crivo::scanner {

struct ScanProgress {
    bool running = false;
    bool paused = false;
    bool cancelling = false;
    bool enumerating = false;
    bool finished = false;
    bool cancelled = false;

    ScanScope scope = ScanScope::Quick;
    std::string scopeLabel;
    std::string currentFile;
    uint32_t activeThreads = 0;

    uint64_t filesDiscovered = 0;
    uint64_t filesScanned = 0;
    uint64_t filesSkippedExt = 0;
    uint64_t filesWhitelisted = 0;
    uint64_t cacheHits = 0;
    uint64_t readErrors = 0;

    uint32_t threatsFound = 0;
    uint32_t suspiciousFound = 0;
    uint32_t toolsFound = 0;
    uint32_t cleanFound = 0;

    uint64_t bytesScanned = 0;
    double elapsedSeconds = 0.0;
    double filesPerSecond = 0.0;
};

class FileScanner {
public:
    FileScanner(
        ConfigStore& config,
        engine::FileAnalyzer& analyzer,
        ScanCache& cache,
        std::string excludedVaultUtf8);
    ~FileScanner();

    FileScanner(const FileScanner&) = delete;
    FileScanner& operator=(const FileScanner&) = delete;

    bool start(ScanScope scope, const std::string& customTargetUtf8 = {}, bool ignoreCache = false);
    void togglePause();
    void cancel();
    bool isRunning() const noexcept { return running_.load(std::memory_order_relaxed); }

    ScanProgress progress() const;
    uint64_t detectionsVersion() const noexcept { return detVersion_.load(std::memory_order_acquire); }
    std::vector<AnalysisResult> copyDetections() const;
    void removeDetectionByPath(const std::string& pathUtf8);
    void clearDetections();

    static std::vector<std::string> resolveRoots(ScanScope scope, const std::string& customTargetUtf8);
    static std::string scopeLabel(ScanScope scope, const std::string& customTargetUtf8);

private:
    void run(ScanScope scope, std::string customTargetUtf8, bool ignoreCache);
    void waitIfPaused() const;

    ConfigStore& config_;
    engine::FileAnalyzer& analyzer_;
    ScanCache& cache_;
    std::string vaultNorm_;

    std::thread coordinator_;
    std::atomic<bool> running_{false};
    std::atomic<bool> paused_{false};
    std::atomic<bool> cancel_{false};
    std::atomic<bool> enumerating_{false};
    std::atomic<bool> finished_{false};
    std::atomic<bool> cancelled_{false};

    std::atomic<uint64_t> discovered_{0}, scanned_{0}, skippedExt_{0}, whitelisted_{0};
    std::atomic<uint64_t> cacheHits_{0}, readErrors_{0}, bytesScanned_{0};
    std::atomic<uint32_t> threats_{0}, suspicious_{0}, tools_{0}, clean_{0}, threads_{0};
    std::atomic<int64_t> startMs_{0};
    std::atomic<double> finalSec_{0.0};
    std::atomic<uint64_t> lastPathMs_{0};

    mutable std::mutex stateMutex_;
    ScanScope scope_ = ScanScope::Quick;
    std::string scopeLabel_;
    std::string currentFile_;

    mutable std::mutex detMutex_;
    std::vector<AnalysisResult> detections_;
    std::atomic<uint64_t> detVersion_{0};
};

} // namespace crivo::scanner
