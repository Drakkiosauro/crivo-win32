// Background ReadDirectoryChangesW monitor for Downloads, Desktop, Temp and Startup folders.
#pragma once

#include "core/ConfigStore.hpp"
#include "core/Types.hpp"
#include "engine/FileAnalyzer.hpp"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace crivo::monitor {

class FolderWatchdog {
public:
    using AlertCallback = std::function<void(const WatchdogEvent&)>;

    FolderWatchdog(ConfigStore& config, engine::FileAnalyzer& analyzer, std::string excludedVaultUtf8);
    ~FolderWatchdog();

    FolderWatchdog(const FolderWatchdog&) = delete;
    FolderWatchdog& operator=(const FolderWatchdog&) = delete;

    void setAlertCallback(AlertCallback cb);
    bool start();
    void stop();
    bool isRunning() const noexcept { return running_.load(std::memory_order_acquire); }

    std::vector<std::string> watchedFolders() const;
    std::vector<WatchdogEvent> copyEvents() const;
    uint64_t eventsVersion() const noexcept { return version_.load(std::memory_order_acquire); }
    uint32_t alertCount() const noexcept { return alerts_.load(std::memory_order_relaxed); }
    void clearEvents();

private:
    void runLoop();

    ConfigStore& config_;
    engine::FileAnalyzer& analyzer_;
    std::string vaultNorm_;

    void* stopEvent_ = nullptr; // HANDLE
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<uint32_t> alerts_{0};
    std::atomic<uint64_t> version_{0};

    mutable std::mutex mutex_;
    std::vector<std::string> folders_;
    std::vector<WatchdogEvent> events_;
    AlertCallback onAlert_;
};

} // namespace crivo::monitor
