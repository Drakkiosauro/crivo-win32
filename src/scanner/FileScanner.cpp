// Multi-thread Windows disk walker skipping reparse points, cloud placeholders and Crivo's vault.
#include "scanner/FileScanner.hpp"

#include "core/Crypto.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"
#include "scanner/ThreadPool.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <chrono>
#include <unordered_set>

namespace crivo::scanner {

namespace {

int64_t steadyMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

void pushDirIfValid(std::vector<std::string>& out, std::unordered_set<std::string>& seen, const std::string& raw) {
    if (raw.empty()) return;
    const std::string expanded = winpath::expandEnv(raw);
    const std::string norm = winpath::normalizeLower(expanded);
    if (!norm.empty() && seen.insert(norm).second && winpath::dirExists(expanded)) {
        out.push_back(expanded);
    }
}

std::wstring buildGlob(const std::wstring& dir) {
    std::wstring base = winpath::toExtendedWide(dir);
    while (base.size() > 3 && base.back() == L'\\') base.pop_back();
    if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
    base.push_back(L'*');
    return base;
}

struct QueuedFile {
    std::string path;
    uint64_t size = 0;
    uint64_t mtime = 0;
};

} // namespace

FileScanner::FileScanner(
    ConfigStore& config,
    engine::FileAnalyzer& analyzer,
    ScanCache& cache,
    std::string excludedVaultUtf8)
    : config_(config),
      analyzer_(analyzer),
      cache_(cache),
      vaultNorm_(winpath::normalizeLower(excludedVaultUtf8)) {}

FileScanner::~FileScanner() {
    cancel();
    if (coordinator_.joinable()) coordinator_.join();
}

std::vector<std::string> FileScanner::resolveRoots(ScanScope scope, const std::string& custom) {
    std::vector<std::string> roots;
    std::unordered_set<std::string> seen;

    switch (scope) {
        case ScanScope::Quick:
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_Downloads));
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_Desktop));
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_Startup));
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_CommonStartup));
            pushDirIfValid(roots, seen, "%TEMP%");
            pushDirIfValid(roots, seen, "%LOCALAPPDATA%\\Temp");
            pushDirIfValid(roots, seen, "%WINDIR%\\Temp");
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_Public));
            pushDirIfValid(roots, seen, "%APPDATA%");
            break;
        case ScanScope::CriticalFolders:
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_Profile));
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_ProgramData));
            pushDirIfValid(roots, seen, winpath::knownFolder(FOLDERID_Public));
            pushDirIfValid(roots, seen, "%WINDIR%\\Temp");
            pushDirIfValid(roots, seen, "%WINDIR%\\Tasks");
            pushDirIfValid(roots, seen, "%WINDIR%\\System32\\Tasks");
            break;
        case ScanScope::FullSystem: {
            wchar_t drives[512]{};
            const DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives) - 1), drives);
            for (const wchar_t* p = drives; p < drives + len && *p != L'\0'; p += wcslen(p) + 1) {
                if (GetDriveTypeW(p) == DRIVE_FIXED) {
                    pushDirIfValid(roots, seen, text::toUtf8(p));
                }
            }
            break;
        }
        case ScanScope::CustomFolder:
            pushDirIfValid(roots, seen, custom);
            break;
        case ScanScope::SingleFile:
            if (!custom.empty()) roots.push_back(custom);
            break;
    }
    return roots;
}

std::string FileScanner::scopeLabel(ScanScope scope, const std::string& custom) {
    switch (scope) {
        case ScanScope::Quick:           return "Scan rápido (Downloads, Temp, AppData)";
        case ScanScope::CriticalFolders: return "Pastas do usuário e sistema";
        case ScanScope::FullSystem:      return "Todos os discos locais";
        case ScanScope::CustomFolder:    return "Pasta: " + custom;
        case ScanScope::SingleFile:      return "Arquivo: " + winpath::fileName(custom);
    }
    return "Varredura";
}

bool FileScanner::start(ScanScope scope, const std::string& custom, bool ignoreCache) {
    if (running_.load(std::memory_order_relaxed)) return false;
    if (coordinator_.joinable()) coordinator_.join();

    discovered_ = 0; scanned_ = 0; skippedExt_ = 0; whitelisted_ = 0;
    cacheHits_ = 0; readErrors_ = 0; bytesScanned_ = 0;
    threats_ = 0; suspicious_ = 0; tools_ = 0; clean_ = 0;
    finalSec_ = 0.0; lastPathMs_ = 0;
    paused_ = false; cancel_ = false; finished_ = false; cancelled_ = false; enumerating_ = true;
    startMs_ = steadyMs();

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        scope_ = scope;
        scopeLabel_ = scopeLabel(scope, custom);
        currentFile_.clear();
    }
    clearDetections();

    running_.store(true, std::memory_order_release);
    coordinator_ = std::thread(&FileScanner::run, this, scope, custom, ignoreCache);
    return true;
}

void FileScanner::togglePause() {
    if (!running_.load(std::memory_order_relaxed)) return;
    paused_.store(!paused_.load(std::memory_order_relaxed), std::memory_order_relaxed);
}

void FileScanner::cancel() {
    if (!running_.load(std::memory_order_relaxed)) return;
    cancel_.store(true, std::memory_order_relaxed);
    paused_.store(false, std::memory_order_relaxed);
}

void FileScanner::waitIfPaused() const {
    while (paused_.load(std::memory_order_relaxed) && !cancel_.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
}

void FileScanner::run(ScanScope scope, std::string custom, bool ignoreCache) {
    const AppConfig cfg = config_.snapshot();
    const uint32_t workers = std::max<uint32_t>(1u, config_.effectiveThreadCount());
    threads_.store(workers, std::memory_order_relaxed);

    const bool useCache = cfg.useCache && !ignoreCache;
    engine::AnalyzeOptions opts;
    opts.skipTrustedSigned = cfg.skipTrustedSignedInBulkScan;
    opts.scanArchives = cfg.scanArchives;
    opts.maxDeepScanBytes = static_cast<size_t>(cfg.maxDeepScanSizeMb) * 1024u * 1024u;
    opts.sensitivity = cfg.sensitivity;

    auto setCurrentFile = [&](const std::string& path) {
        const uint64_t now = static_cast<uint64_t>(steadyMs());
        uint64_t prev = lastPathMs_.load(std::memory_order_relaxed);
        if (now - prev >= 35 && lastPathMs_.compare_exchange_weak(prev, now, std::memory_order_relaxed)) {
            std::lock_guard<std::mutex> lock(stateMutex_);
            currentFile_ = path;
        }
    };

    auto commitVerdict = [&](AnalysisResult&& r) {
        scanned_.fetch_add(1, std::memory_order_relaxed);
        bytesScanned_.fetch_add(r.fileSize, std::memory_order_relaxed);
        switch (r.verdict) {
            case Verdict::Clean:           clean_.fetch_add(1, std::memory_order_relaxed); break;
            case Verdict::Whitelisted:     whitelisted_.fetch_add(1, std::memory_order_relaxed); break;
            case Verdict::Error:           readErrors_.fetch_add(1, std::memory_order_relaxed); break;
            case Verdict::ToolInfo:        tools_.fetch_add(1, std::memory_order_relaxed); break;
            case Verdict::Suspicious:      suspicious_.fetch_add(1, std::memory_order_relaxed); break;
            case Verdict::ConfirmedThreat: threats_.fetch_add(1, std::memory_order_relaxed); break;
        }
        if (r.verdict == Verdict::ToolInfo || r.verdict == Verdict::Suspicious || r.verdict == Verdict::ConfirmedThreat) {
            // Trim large per-file tables in bulk lists; Raio-X re-parses on demand.
            r.pe.imports.clear();
            r.pe.imports.shrink_to_fit();
            r.strings.iocs.clear();
            r.strings.iocs.shrink_to_fit();
            r.dotNet.userStringSamples.clear();
            std::lock_guard<std::mutex> lock(detMutex_);
            detections_.push_back(std::move(r));
            detVersion_.fetch_add(1, std::memory_order_release);
        }
    };

    auto process = [&](QueuedFile item) {
        waitIfPaused();
        if (cancel_.load(std::memory_order_relaxed)) return;
        setCurrentFile(item.path);

        if (config_.isPathWhitelisted(item.path)) {
            AnalysisResult wl;
            wl.filePath = item.path;
            wl.fileSize = item.size;
            wl.verdict = Verdict::Whitelisted;
            commitVerdict(std::move(wl));
            return;
        }

        if (useCache) {
            CachedVerdict cached;
            if (cache_.lookup(item.path, item.size, item.mtime, opts.sensitivity, cached)) {
                cacheHits_.fetch_add(1, std::memory_order_relaxed);
                AnalysisResult r;
                r.filePath = std::move(item.path);
                r.fileName = winpath::fileName(r.filePath);
                r.extension = winpath::extensionLower(r.filePath);
                r.fileSize = item.size;
                r.lastWriteTime = item.mtime;
                r.sha256 = std::move(cached.sha256);
                r.fromCache = true;
                if (!r.sha256.empty() && config_.isHashWhitelisted(r.sha256)) {
                    r.verdict = Verdict::Whitelisted;
                } else {
                    r.verdict = cached.verdict;
                    r.riskScore = cached.riskScore;
                    r.classification = std::move(cached.classification);
                    r.summary = std::move(cached.summary);
                    r.signature.status = cached.signatureStatus;
                    r.signature.signerName = std::move(cached.signerName);
                    r.analyzedAtUnix = cached.scannedAtUnix;
                }
                commitVerdict(std::move(r));
                return;
            }
        }

        AnalysisResult r = analyzer_.analyzeFile(item.path, opts);
        if (cfg.useCache && r.verdict != Verdict::Error && r.verdict != Verdict::Whitelisted) {
            cache_.put(r, opts.sensitivity);
        }
        commitVerdict(std::move(r));
    };

    ThreadPool pool(workers, std::max<size_t>(workers * 256, 2048));
    const auto roots = resolveRoots(scope, custom);

    if (scope == ScanScope::SingleFile && !roots.empty()) {
        const auto meta = crypto::readFileMeta(roots[0]);
        discovered_.fetch_add(1, std::memory_order_relaxed);
        pool.enqueue([&, q = QueuedFile{roots[0], meta.fileSize, meta.lastWriteTime}]() mutable {
            process(std::move(q));
        }, &cancel_);
    } else {
        std::vector<std::wstring> stack;
        stack.reserve(256);
        for (auto it = roots.rbegin(); it != roots.rend(); ++it) {
            stack.push_back(text::toWide(*it));
        }

        while (!stack.empty() && !cancel_.load(std::memory_order_relaxed)) {
            waitIfPaused();
            if (cancel_.load(std::memory_order_relaxed)) break;

            std::wstring dirW = std::move(stack.back());
            stack.pop_back();

            const std::string dirUtf8 = text::toUtf8(dirW);
            if (!vaultNorm_.empty() && winpath::isInsideFolder(dirUtf8, vaultNorm_)) continue;
            if (config_.isPathWhitelisted(dirUtf8)) continue;

            const std::string low = winpath::normalizeLower(dirUtf8);
            if (low.find("\\system volume information") != std::string::npos ||
                low.find("\\$recycle.bin") != std::string::npos ||
                low.find("\\winsxs\\temp\\") != std::string::npos) {
                continue;
            }

            WIN32_FIND_DATAW fd{};
            HANDLE hFind = FindFirstFileExW(
                buildGlob(dirW).c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (hFind == INVALID_HANDLE_VALUE) continue;

            do {
                if (cancel_.load(std::memory_order_relaxed)) break;
                if (fd.cFileName[0] == L'.' &&
                    (fd.cFileName[1] == L'\0' || (fd.cFileName[1] == L'.' && fd.cFileName[2] == L'\0'))) {
                    continue;
                }
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
                // Avoid triggering OneDrive Files On-Demand cloud downloads during disk walks.
                if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) != 0) continue;

                std::wstring fullW = dirW;
                if (!fullW.empty() && fullW.back() != L'\\') fullW.push_back(L'\\');
                fullW.append(fd.cFileName);

                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    stack.push_back(std::move(fullW));
                    continue;
                }

                std::string fullUtf8 = text::toUtf8(fullW);
                const std::string ext = winpath::extensionLower(fullUtf8);
                if (!cfg.scanAllExtensions && !winpath::isPriorityScanExtension(ext)) {
                    skippedExt_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }

                const uint64_t fsize = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
                const uint64_t mtime = (static_cast<uint64_t>(fd.ftLastWriteTime.dwHighDateTime) << 32) | fd.ftLastWriteTime.dwLowDateTime;
                discovered_.fetch_add(1, std::memory_order_relaxed);
                pool.enqueue([&, q = QueuedFile{std::move(fullUtf8), fsize, mtime}]() mutable {
                    process(std::move(q));
                }, &cancel_);
            } while (FindNextFileW(hFind, &fd));

            FindClose(hFind);
        }
    }

    enumerating_.store(false, std::memory_order_relaxed);
    if (cancel_.load(std::memory_order_relaxed)) pool.clearPending();
    pool.waitIdle();
    pool.stop();
    cache_.flush();

    const double elapsed = std::max(0.001, static_cast<double>(steadyMs() - startMs_.load(std::memory_order_relaxed)) / 1000.0);
    finalSec_.store(elapsed, std::memory_order_relaxed);

    const bool wasCancelled = cancel_.load(std::memory_order_relaxed);
    cancelled_.store(wasCancelled, std::memory_order_relaxed);
    finished_.store(true, std::memory_order_relaxed);

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        currentFile_.clear();
        if (!wasCancelled) {
            config_.recordLastScan(scopeLabel_, scanned_.load(), cacheHits_.load(),
                                   threats_.load(), suspicious_.load(), tools_.load(), elapsed);
        }
    }
    running_.store(false, std::memory_order_release);
}

ScanProgress FileScanner::progress() const {
    ScanProgress p;
    p.running = running_.load(std::memory_order_acquire);
    p.paused = paused_.load(std::memory_order_relaxed);
    p.cancelling = cancel_.load(std::memory_order_relaxed) && p.running;
    p.enumerating = enumerating_.load(std::memory_order_relaxed) && p.running;
    p.finished = finished_.load(std::memory_order_relaxed);
    p.cancelled = cancelled_.load(std::memory_order_relaxed);
    p.activeThreads = threads_.load(std::memory_order_relaxed);
    p.filesDiscovered = discovered_.load(std::memory_order_relaxed);
    p.filesScanned = scanned_.load(std::memory_order_relaxed);
    p.filesSkippedExt = skippedExt_.load(std::memory_order_relaxed);
    p.filesWhitelisted = whitelisted_.load(std::memory_order_relaxed);
    p.cacheHits = cacheHits_.load(std::memory_order_relaxed);
    p.readErrors = readErrors_.load(std::memory_order_relaxed);
    p.threatsFound = threats_.load(std::memory_order_relaxed);
    p.suspiciousFound = suspicious_.load(std::memory_order_relaxed);
    p.toolsFound = tools_.load(std::memory_order_relaxed);
    p.cleanFound = clean_.load(std::memory_order_relaxed);
    p.bytesScanned = bytesScanned_.load(std::memory_order_relaxed);
    p.elapsedSeconds = p.running
        ? std::max(0.0, static_cast<double>(steadyMs() - startMs_.load(std::memory_order_relaxed)) / 1000.0)
        : finalSec_.load(std::memory_order_relaxed);
    if (p.elapsedSeconds > 0.05) {
        p.filesPerSecond = static_cast<double>(p.filesScanned) / p.elapsedSeconds;
    }
    std::lock_guard<std::mutex> lock(stateMutex_);
    p.scope = scope_;
    p.scopeLabel = scopeLabel_;
    p.currentFile = currentFile_;
    return p;
}

std::vector<AnalysisResult> FileScanner::copyDetections() const {
    std::lock_guard<std::mutex> lock(detMutex_);
    return detections_;
}

void FileScanner::removeDetectionByPath(const std::string& pathUtf8) {
    const std::string norm = winpath::normalizeLower(pathUtf8);
    std::lock_guard<std::mutex> lock(detMutex_);
    const size_t before = detections_.size();
    std::erase_if(detections_, [&](const AnalysisResult& r) {
        return winpath::normalizeLower(r.filePath) == norm;
    });
    if (detections_.size() != before) detVersion_.fetch_add(1, std::memory_order_release);
}

void FileScanner::clearDetections() {
    std::lock_guard<std::mutex> lock(detMutex_);
    detections_.clear();
    detVersion_.fetch_add(1, std::memory_order_release);
}

} // namespace crivo::scanner
