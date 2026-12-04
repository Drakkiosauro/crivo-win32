// Overlapped ReadDirectoryChangesW watcher with settle debounce so browser downloads finish first.
#include "monitor/FolderWatchdog.hpp"

#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <unordered_map>
#include <unordered_set>

namespace crivo::monitor {

namespace {

constexpr size_t kMaxEvents = 200;
constexpr int64_t kDebounceMs = 550;

int64_t steadyMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

struct WatchSlot {
    std::string dirUtf8;
    HANDLE dirHandle = INVALID_HANDLE_VALUE;
    HANDLE ioEvent = nullptr;
    OVERLAPPED ov{};
    std::vector<uint8_t> buffer;
    bool pending = false;

    ~WatchSlot() {
        if (dirHandle != INVALID_HANDLE_VALUE) {
            CancelIo(dirHandle);
            CloseHandle(dirHandle);
        }
        if (ioEvent) CloseHandle(ioEvent);
    }

    bool issueRead() {
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = ioEvent;
        ResetEvent(ioEvent);
        const DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
        const BOOL ok = ReadDirectoryChangesW(
            dirHandle, buffer.data(), static_cast<DWORD>(buffer.size()),
            TRUE, filter, nullptr, &ov, nullptr);
        pending = (ok != 0);
        return pending;
    }
};

std::vector<std::string> defaultWatchFolders() {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    auto push = [&](const std::string& raw) {
        if (raw.empty()) return;
        const std::string exp = winpath::expandEnv(raw);
        const std::string norm = winpath::normalizeLower(exp);
        if (!norm.empty() && seen.insert(norm).second && winpath::dirExists(exp)) {
            out.push_back(exp);
        }
    };
    push(winpath::knownFolder(FOLDERID_Downloads));
    push(winpath::knownFolder(FOLDERID_Desktop));
    push(winpath::knownFolder(FOLDERID_Startup));
    push(winpath::knownFolder(FOLDERID_CommonStartup));
    push("%TEMP%");
    return out;
}

bool isPartialDownloadExt(std::string_view ext) noexcept {
    return ext == ".crdownload" || ext == ".part" || ext == ".opdownload" || ext == ".download";
}

} // namespace

FolderWatchdog::FolderWatchdog(ConfigStore& config, engine::FileAnalyzer& analyzer, std::string excludedVaultUtf8)
    : config_(config),
      analyzer_(analyzer),
      vaultNorm_(winpath::normalizeLower(excludedVaultUtf8)) {
    folders_ = defaultWatchFolders();
}

FolderWatchdog::~FolderWatchdog() {
    stop();
}

void FolderWatchdog::setAlertCallback(AlertCallback cb) {
    std::lock_guard<std::mutex> lock(mutex_);
    onAlert_ = std::move(cb);
}

bool FolderWatchdog::start() {
    if (running_.load(std::memory_order_acquire)) return true;
    stop();

    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stopEvent_) return false;

    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&FolderWatchdog::runLoop, this);
    return true;
}

void FolderWatchdog::stop() {
    if (stopEvent_) {
        SetEvent(reinterpret_cast<HANDLE>(stopEvent_));
    }
    if (thread_.joinable()) {
        thread_.join();
    }
    if (stopEvent_) {
        CloseHandle(reinterpret_cast<HANDLE>(stopEvent_));
        stopEvent_ = nullptr;
    }
    running_.store(false, std::memory_order_release);
}

std::vector<std::string> FolderWatchdog::watchedFolders() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return folders_;
}

std::vector<WatchdogEvent> FolderWatchdog::copyEvents() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
}

void FolderWatchdog::clearEvents() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
    alerts_.store(0, std::memory_order_relaxed);
    version_.fetch_add(1, std::memory_order_release);
}

void FolderWatchdog::runLoop() {
    const auto dirs = watchedFolders();
    std::vector<std::unique_ptr<WatchSlot>> slots;
    std::vector<HANDLE> waitHandles;
    waitHandles.push_back(reinterpret_cast<HANDLE>(stopEvent_));

    for (const auto& dir : dirs) {
        HANDLE hDir = CreateFileW(
            text::toWide(dir).c_str(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            nullptr);
        if (hDir == INVALID_HANDLE_VALUE) continue;

        auto slot = std::make_unique<WatchSlot>();
        slot->dirUtf8 = dir;
        slot->dirHandle = hDir;
        slot->ioEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        slot->buffer.resize(64u * 1024u);
        if (slot->ioEvent && slot->issueRead()) {
            waitHandles.push_back(slot->ioEvent);
            slots.push_back(std::move(slot));
        }
    }

    if (slots.empty()) {
        running_.store(false, std::memory_order_release);
        return;
    }

    // Map normalized path -> (original path, deadline ms) to coalesce write bursts.
    std::unordered_map<std::string, std::pair<std::string, int64_t>> debounce;

    for (;;) {
        const DWORD timeout = debounce.empty() ? 500 : 120;
        const DWORD w = WaitForMultipleObjects(static_cast<DWORD>(waitHandles.size()), waitHandles.data(), FALSE, timeout);
        if (w == WAIT_OBJECT_0) break;

        const int64_t now = steadyMs();
        if (w > WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + waitHandles.size()) {
            const size_t idx = static_cast<size_t>(w - WAIT_OBJECT_0 - 1);
            auto& slot = *slots[idx];
            DWORD bytes = 0;
            if (GetOverlappedResult(slot.dirHandle, &slot.ov, &bytes, FALSE) && bytes > 0) {
                const uint8_t* ptr = slot.buffer.data();
                for (;;) {
                    const auto* fni = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(ptr);
                    if (fni->Action == FILE_ACTION_ADDED ||
                        fni->Action == FILE_ACTION_MODIFIED ||
                        fni->Action == FILE_ACTION_RENAMED_NEW_NAME) {
                        const std::wstring rel(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                        const std::string full = slot.dirUtf8 + "\\" + text::toUtf8(rel);
                        const std::string ext = winpath::extensionLower(full);
                        if (!isPartialDownloadExt(ext) && winpath::isPriorityScanExtension(ext)) {
                            const std::string norm = winpath::normalizeLower(full);
                            if ((vaultNorm_.empty() || !winpath::isInsideFolder(full, vaultNorm_)) &&
                                !config_.isPathWhitelisted(full)) {
                                debounce[norm] = {full, now + kDebounceMs};
                            }
                        }
                    }
                    if (fni->NextEntryOffset == 0) break;
                    ptr += fni->NextEntryOffset;
                }
            }
            slot.issueRead();
        }

        std::vector<std::string> ready;
        for (auto it = debounce.begin(); it != debounce.end();) {
            if (now >= it->second.second) {
                ready.push_back(std::move(it->second.first));
                it = debounce.erase(it);
            } else {
                ++it;
            }
        }

        if (!ready.empty()) {
            const AppConfig cfg = config_.snapshot();
            engine::AnalyzeOptions opts;
            opts.skipTrustedSigned = cfg.skipTrustedSignedInBulkScan;
            opts.scanArchives = cfg.scanArchives;
            opts.maxDeepScanBytes = static_cast<size_t>(cfg.maxDeepScanSizeMb) * 1024u * 1024u;
            opts.sensitivity = cfg.sensitivity;

            for (const auto& filePath : ready) {
                if (WaitForSingleObject(reinterpret_cast<HANDLE>(stopEvent_), 0) == WAIT_OBJECT_0) break;
                if (!winpath::fileExists(filePath)) continue;

                const AnalysisResult r = analyzer_.analyzeFile(filePath, opts);
                if (r.verdict == Verdict::Error || r.verdict == Verdict::Whitelisted) continue;

                WatchdogEvent ev;
                ev.timestampUnix = text::nowUnixSeconds();
                ev.filePath = r.filePath;
                ev.fileName = r.fileName;
                ev.riskScore = r.riskScore;
                ev.verdict = r.verdict;
                ev.reason = r.classification + " - " + r.summary;
                ev.alertRaised = (r.verdict == Verdict::Suspicious || r.verdict == Verdict::ConfirmedThreat);

                AlertCallback cbCopy;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    events_.insert(events_.begin(), ev);
                    if (events_.size() > kMaxEvents) events_.resize(kMaxEvents);
                    if (ev.alertRaised) {
                        alerts_.fetch_add(1, std::memory_order_relaxed);
                        cbCopy = onAlert_;
                    }
                    version_.fetch_add(1, std::memory_order_release);
                }
                if (cbCopy) cbCopy(ev);
            }
        }
    }

    running_.store(false, std::memory_order_release);
}

} // namespace crivo::monitor
