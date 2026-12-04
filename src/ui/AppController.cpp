// Wires Crivo's UI state to worker threads, Windows common item dialogs and tray notifications.
#include "ui/AppController.hpp"

#include "core/ReportExporter.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"
#include "net/HashLookup.hpp"
#include "ui/ShellIntegration.hpp"

#include <windows.h>
#include <shobjidl.h>
#include <imgui.h>

#include <algorithm>
#include <cstdio>

namespace crivo::ui {

AppController::AppController()
    : dataDir_(winpath::appDataDir()),
      config_(dataDir_ + "\\config.json"),
      rules_(dataDir_ + "\\rules"),
      cache_(dataDir_ + "\\cache.db"),
      analyzer_(config_, &rules_),
      quarantine_(dataDir_ + "\\quarantine"),
      scanner_(config_, analyzer_, cache_, dataDir_ + "\\quarantine"),
      persistence_(analyzer_, dataDir_ + "\\persistence_backup"),
      watchdog_(config_, analyzer_, dataDir_ + "\\quarantine") {
    config_.load();
    rules_.reload();
    cache_.open();
    quarantine_.refresh();
    cacheStats_ = cache_.stats();
    persBackups_ = persistence_.listBackups();
    contextMenuInstalled = shell::isContextMenuRegistered();

    const AppConfig snap = config_.snapshot();
    std::snprintf(vtKeyBuf, sizeof(vtKeyBuf), "%s", snap.virusTotalApiKey.c_str());
    std::snprintf(mbKeyBuf, sizeof(mbKeyBuf), "%s", snap.malwareBazaarApiKey.c_str());

    watchdog_.setAlertCallback([this](const WatchdogEvent& ev) {
        const std::string msg = "Monitor detectou " + ev.fileName + " (" + std::to_string(ev.riskScore) + "/100).";
        pushToast(msg, ev.verdict == Verdict::ConfirmedThreat ? ToastTone::Error : ToastTone::Warning, 7.0);
        if (config_.snapshot().trayNotifications) {
            std::function<void(const std::string&, const std::string&, bool)> fn;
            {
                std::lock_guard<std::mutex> lock(balloonMutex_);
                fn = trayBalloonFn_;
            }
            if (fn) {
                fn("Crivo - arquivo sinalizado", ev.fileName + " (score " + std::to_string(ev.riskScore) + "/100)", true);
            }
        }
    });

    if (snap.watchdogEnabled) {
        watchdog_.start();
    }
}

AppController::~AppController() {
    watchdog_.stop();
    scanner_.cancel();
    persCancel_.store(true, std::memory_order_relaxed);
    if (xrayThread_.joinable()) xrayThread_.join();
    if (lookupThread_.joinable()) lookupThread_.join();
    if (procThread_.joinable()) procThread_.join();
    if (persThread_.joinable()) persThread_.join();
    cache_.close();
}

void AppController::setTrayBalloonHandler(std::function<void(const std::string&, const std::string&, bool)> fn) {
    std::lock_guard<std::mutex> lock(balloonMutex_);
    trayBalloonFn_ = std::move(fn);
}

void AppController::pushToast(std::string textStr, ToastTone tone, double sec) {
    const double now = ImGui::GetCurrentContext() ? ImGui::GetTime() : 0.0;
    std::lock_guard<std::mutex> lock(toastMutex_);
    if (toasts_.size() >= 4) toasts_.erase(toasts_.begin());
    toasts_.push_back({std::move(textStr), tone, now + sec});
}

std::vector<Toast> AppController::copyToasts() const {
    std::lock_guard<std::mutex> lock(toastMutex_);
    return toasts_;
}

void AppController::tick() {
    const double now = ImGui::GetTime();
    scanProg_ = scanner_.progress();

    if (scanProg_.running && (now - lastRateSampleTime_ >= 0.25)) {
        std::rotate(rateHistory_.begin(), rateHistory_.begin() + 1, rateHistory_.end());
        rateHistory_.back() = static_cast<float>(scanProg_.filesPerSecond);
        lastRateSampleTime_ = now;
    }

    const uint64_t dVer = scanner_.detectionsVersion();
    if (dVer != lastDetVer_) {
        detections_ = scanner_.copyDetections();
        std::stable_sort(detections_.begin(), detections_.end(), [](const AnalysisResult& a, const AnalysisResult& b) {
            if (a.riskScore != b.riskScore) return a.riskScore > b.riskScore;
            return text::toLowerAscii(a.fileName) < text::toLowerAscii(b.fileName);
        });
        lastDetVer_ = dVer;
    }

    if (prevScanRunning_ && !scanProg_.running) {
        refreshCacheStats();
        if (scanProg_.cancelled) {
            pushToast("Varredura cancelada.", ToastTone::Warning);
        } else {
            char buf[160]{};
            std::snprintf(buf, sizeof(buf),
                          "Concluído: %llu arquivos (%u ameaças, %u suspeitos, %u uso duplo).",
                          static_cast<unsigned long long>(scanProg_.filesScanned),
                          scanProg_.threatsFound, scanProg_.suspiciousFound, scanProg_.toolsFound);
            const ToastTone t = scanProg_.threatsFound > 0 ? ToastTone::Error
                              : (scanProg_.suspiciousFound > 0 ? ToastTone::Warning : ToastTone::Success);
            pushToast(buf, t, 5.5);
        }
    }
    prevScanRunning_ = scanProg_.running;

    if (xrayReady_.exchange(false, std::memory_order_acq_rel)) {
        std::lock_guard<std::mutex> lock(xrayMutex_);
        xrayRes_ = std::move(xrayIncoming_);
        hasXRay_ = true;
        mbResult_ = {};
        vtResult_ = {};
    }

    if (lookupReady_.exchange(false, std::memory_order_acq_rel)) {
        OnlineLookupResult done;
        {
            std::lock_guard<std::mutex> lock(lookupMutex_);
            done = std::move(lookupIncoming_);
        }
        if (done.provider == "VirusTotal") vtResult_ = done;
        else mbResult_ = done;

        const ToastTone t = done.hasError ? ToastTone::Warning
                          : (done.positives > 0 ? ToastTone::Error : ToastTone::Info);
        pushToast(done.provider + ": " + done.detail, t, 4.5);
    }

    if (procReady_.exchange(false, std::memory_order_acq_rel)) {
        std::lock_guard<std::mutex> lock(procMutex_);
        procSnap_ = std::move(procIncoming_);
        hasProcs_ = true;
    }

    if (persReady_.exchange(false, std::memory_order_acq_rel)) {
        {
            std::lock_guard<std::mutex> lock(persMutex_);
            persItems_ = std::move(persIncoming_);
        }
        hasPers_ = true;
        persUnix_ = text::nowUnixSeconds();
        size_t flagged = 0;
        for (const auto& it : persItems_) {
            if (it.verdict == Verdict::Suspicious || it.verdict == Verdict::ConfirmedThreat) ++flagged;
        }
        char buf[128]{};
        std::snprintf(buf, sizeof(buf), "Auditoria pronta: %zu entradas (%zu com alerta).", persItems_.size(), flagged);
        pushToast(buf, flagged > 0 ? ToastTone::Warning : ToastTone::Success);
    }

    const uint64_t wdVer = watchdog_.eventsVersion();
    if (wdVer != lastWdVer_) {
        wdEvents_ = watchdog_.copyEvents();
        lastWdVer_ = wdVer;
    }

    if (activeTab == NavTab::Settings && (now - lastCacheRefresh_ > 3.0) && !scanProg_.running) {
        refreshCacheStats();
    }

    {
        std::lock_guard<std::mutex> lock(toastMutex_);
        std::erase_if(toasts_, [&](const Toast& t) { return now >= t.expiresAt; });
    }
}

void AppController::startScan(ScanScope scope, const std::string& customTarget, bool ignoreCache) {
    if (scope == ScanScope::CustomFolder && text::trim(customTarget).empty()) {
        pushToast("Escolha uma pasta antes de iniciar.", ToastTone::Warning);
        return;
    }
    rateHistory_.fill(0.0f);
    if (scanner_.start(scope, customTarget, ignoreCache)) {
        activeTab = NavTab::Scanner;
        pushToast("Iniciado: " + scanner::FileScanner::scopeLabel(scope, customTarget), ToastTone::Info, 2.5);
    } else {
        pushToast("Já existe uma varredura rodando.", ToastTone::Warning);
    }
}

void AppController::inspectInXRay(const std::string& filePath, bool switchTab) {
    const std::string p = text::trim(filePath);
    if (p.empty()) return;
    if (switchTab) activeTab = NavTab::XRay;
    if (xrayBusy_.load(std::memory_order_relaxed)) {
        pushToast("Aguarde a análise atual terminar.", ToastTone::Warning);
        return;
    }
    if (xrayThread_.joinable()) xrayThread_.join();

    xrayPath_ = p;
    xrayBusy_.store(true, std::memory_order_release);
    xrayThread_ = std::thread([this, target = p]() {
        AnalysisResult r = analyzer_.analyzeDeep(target);
        {
            std::lock_guard<std::mutex> lock(xrayMutex_);
            xrayIncoming_ = std::move(r);
        }
        xrayReady_.store(true, std::memory_order_release);
        xrayBusy_.store(false, std::memory_order_release);
    });
}

void AppController::runOnlineLookup(bool virusTotal) {
    if (!hasXRay_ || !text::isValidSha256Hex(xrayRes_.sha256)) {
        pushToast("Nenhum SHA-256 disponível para consulta.", ToastTone::Warning);
        return;
    }
    if (lookupBusy_.load(std::memory_order_relaxed)) {
        pushToast("Consulta online já em andamento.", ToastTone::Info);
        return;
    }
    if (lookupThread_.joinable()) lookupThread_.join();

    const std::string sha = xrayRes_.sha256;
    const AppConfig cfg = config_.snapshot();
    lookupBusy_.store(true, std::memory_order_release);
    lookupThread_ = std::thread([this, virusTotal, sha, cfg]() {
        OnlineLookupResult r = virusTotal
            ? net::queryVirusTotal(sha, cfg.virusTotalApiKey)
            : net::queryMalwareBazaar(sha, cfg.malwareBazaarApiKey);
        {
            std::lock_guard<std::mutex> lock(lookupMutex_);
            lookupIncoming_ = std::move(r);
        }
        lookupReady_.store(true, std::memory_order_release);
        lookupBusy_.store(false, std::memory_order_release);
    });
}

void AppController::exportCurrentXRay(bool asJson) {
    if (!hasXRay_) return;
    const std::string base = xrayRes_.fileName + (asJson ? ".crivo.json" : ".crivo.md");
    const std::string dst = pickSaveFile("Salvar relatório do Raio-X", base, asJson);
    if (dst.empty()) return;

    std::string err;
    const bool ok = asJson ? report::exportJson(xrayRes_, dst, &err) : report::exportMarkdown(xrayRes_, dst, &err);
    pushToast(ok ? ("Relatório salvo em " + winpath::fileName(dst)) : err,
              ok ? ToastTone::Success : ToastTone::Error);
}

void AppController::refreshProcesses() {
    if (procBusy_.load(std::memory_order_relaxed)) return;
    if (procThread_.joinable()) procThread_.join();
    procBusy_.store(true, std::memory_order_release);
    procThread_ = std::thread([this]() {
        auto snap = procMonitor_.capture(true);
        {
            std::lock_guard<std::mutex> lock(procMutex_);
            procIncoming_ = std::move(snap);
        }
        procReady_.store(true, std::memory_order_release);
        procBusy_.store(false, std::memory_order_release);
    });
}

bool AppController::terminateProcess(uint32_t pid, const std::string& name) {
    std::string err;
    if (monitor::ProcessMonitor::terminate(pid, err)) {
        pushToast("Processo encerrado: " + name + " (PID " + std::to_string(pid) + ").", ToastTone::Success);
        refreshProcesses();
        return true;
    }
    pushToast(err, ToastTone::Error, 5.5);
    return false;
}

void AppController::startPersistenceAudit() {
    if (persBusy_.load(std::memory_order_relaxed)) return;
    if (persThread_.joinable()) persThread_.join();
    persCancel_.store(false, std::memory_order_relaxed);
    persBusy_.store(true, std::memory_order_release);
    persThread_ = std::thread([this]() {
        auto items = persistence_.runAudit(&persCancel_);
        {
            std::lock_guard<std::mutex> lock(persMutex_);
            persIncoming_ = std::move(items);
        }
        persReady_.store(true, std::memory_order_release);
        persBusy_.store(false, std::memory_order_release);
    });
}

void AppController::refreshPersistenceBackups() {
    persBackups_ = persistence_.listBackups();
}

void AppController::remediatePersistence(const PersistenceItem& item) {
    const auto op = persistence_.remediate(item);
    pushToast(op.message, op.success ? ToastTone::Success : ToastTone::Error, 5.5);
    if (op.success) {
        refreshPersistenceBackups();
        startPersistenceAudit();
    }
}

void AppController::restorePersistenceBackup(const std::string& id) {
    const auto op = persistence_.restoreBackup(id);
    pushToast(op.message, op.success ? ToastTone::Success : ToastTone::Error, 5.0);
    if (op.success) {
        refreshPersistenceBackups();
        startPersistenceAudit();
    }
}

void AppController::deletePersistenceBackup(const std::string& id) {
    const auto op = persistence_.deleteBackup(id);
    pushToast(op.message, op.success ? ToastTone::Info : ToastTone::Error);
    refreshPersistenceBackups();
}

void AppController::setWatchdog(bool enable) {
    if (enable) {
        if (watchdog_.start()) {
            config_.setWatchdogEnabled(true);
            pushToast("Monitor de pastas ativado (Downloads, Desktop, Temp, Startup).", ToastTone::Success);
        } else {
            pushToast("Não foi possível iniciar o monitor de pastas.", ToastTone::Error);
        }
    } else {
        watchdog_.stop();
        config_.setWatchdogEnabled(false);
        pushToast("Monitor de pastas pausado.", ToastTone::Info, 2.5);
    }
}

bool AppController::quarantineAnalysis(const AnalysisResult& a) {
    const auto op = quarantine_.isolate(a);
    if (op.success) {
        cache_.invalidatePath(a.filePath);
        scanner_.removeDetectionByPath(a.filePath);
        pushToast("Isolado: " + winpath::fileName(a.filePath), ToastTone::Success);
        return true;
    }
    pushToast(op.message, ToastTone::Error, 6.0);
    return false;
}

bool AppController::quarantineRawFile(const std::string& path, const std::string& reason) {
    const auto op = quarantine_.isolateFile(path, reason);
    if (op.success) {
        cache_.invalidatePath(path);
        scanner_.removeDetectionByPath(path);
        pushToast("Isolado: " + winpath::fileName(path), ToastTone::Success);
        return true;
    }
    pushToast(op.message, ToastTone::Error, 6.0);
    return false;
}

bool AppController::restoreQuarantined(const std::string& id, bool alsoWhitelist) {
    std::string origPath, sha, name;
    for (const auto& e : quarantine_.list()) {
        if (e.id == id) {
            origPath = e.originalPath;
            sha = e.sha256;
            name = e.originalName;
            break;
        }
    }
    const auto op = quarantine_.restore(id, false);
    if (op.success) {
        if (!origPath.empty()) cache_.invalidatePath(origPath);
        if (alsoWhitelist && text::isValidSha256Hex(sha)) {
            config_.addWhitelistHash(sha, name);
            pushToast("Restaurado e adicionado à whitelist.", ToastTone::Success);
        } else {
            pushToast(op.message, ToastTone::Success);
        }
        return true;
    }
    pushToast(op.message, ToastTone::Error, 6.0);
    return false;
}

bool AppController::deleteQuarantined(const std::string& id) {
    const auto op = quarantine_.removePermanently(id);
    if (selectedQuarantineId == id) selectedQuarantineId.clear();
    pushToast(op.message, op.success ? ToastTone::Success : ToastTone::Error);
    return op.success;
}

bool AppController::whitelistHash(const std::string& sha, const std::string& label, const std::string& optionalPath) {
    if (config_.addWhitelistHash(sha, label)) {
        if (!optionalPath.empty()) {
            cache_.invalidatePath(optionalPath);
            scanner_.removeDetectionByPath(optionalPath);
        }
        pushToast("Hash adicionado à whitelist.", ToastTone::Success);
        return true;
    }
    pushToast("SHA-256 inválido (64 hex) ou já cadastrado.", ToastTone::Warning);
    return false;
}

bool AppController::whitelistFolder(const std::string& folder) {
    if (config_.addWhitelistFolder(folder)) {
        pushToast("Pasta adicionada à whitelist.", ToastTone::Success);
        return true;
    }
    pushToast("Pasta vazia ou já cadastrada.", ToastTone::Warning);
    return false;
}

void AppController::reloadRules() {
    const auto st = rules_.reload();
    char buf[128]{};
    std::snprintf(buf, sizeof(buf), "Regras recarregadas: %zu ativas em %zu arquivo(s).", st.rulesActive, st.filesLoaded);
    pushToast(buf, st.errors.empty() ? ToastTone::Success : ToastTone::Warning);
}

void AppController::refreshCacheStats() {
    cacheStats_ = cache_.stats();
    lastCacheRefresh_ = ImGui::GetCurrentContext() ? ImGui::GetTime() : 0.0;
}

std::string AppController::pickFolder(const char* titleUtf8) const {
    std::string out;
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) && dlg) {
        DWORD opts = 0;
        dlg->GetOptions(&opts);
        dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        if (titleUtf8) dlg->SetTitle(text::toWide(titleUtf8).c_str());
        if (SUCCEEDED(dlg->Show(reinterpret_cast<HWND>(hwnd)))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR p = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                    out = text::toUtf8(p);
                    CoTaskMemFree(p);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return out;
}

std::string AppController::pickFile(const char* titleUtf8) const {
    std::string out;
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) && dlg) {
        DWORD opts = 0;
        dlg->GetOptions(&opts);
        dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST);
        if (titleUtf8) dlg->SetTitle(text::toWide(titleUtf8).c_str());
        static const COMDLG_FILTERSPEC kSpec[] = {
            { L"Executáveis, scripts e pacotes", L"*.exe;*.dll;*.sys;*.scr;*.ocx;*.ps1;*.bat;*.cmd;*.vbs;*.js;*.hta;*.py;*.zip;*.msi" },
            { L"Todos os arquivos", L"*.*" }
        };
        dlg->SetFileTypes(2, kSpec);
        dlg->SetFileTypeIndex(2);
        if (SUCCEEDED(dlg->Show(reinterpret_cast<HWND>(hwnd)))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR p = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                    out = text::toUtf8(p);
                    CoTaskMemFree(p);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return out;
}

std::string AppController::pickSaveFile(const char* titleUtf8, const std::string& defaultName, bool json) const {
    std::string out;
    IFileSaveDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) && dlg) {
        if (titleUtf8) dlg->SetTitle(text::toWide(titleUtf8).c_str());
        dlg->SetFileName(text::toWide(defaultName).c_str());
        dlg->SetDefaultExtension(json ? L"json" : L"md");
        const COMDLG_FILTERSPEC spec = json
            ? COMDLG_FILTERSPEC{ L"Relatório JSON (*.json)", L"*.json" }
            : COMDLG_FILTERSPEC{ L"Relatório Markdown (*.md)", L"*.md" };
        dlg->SetFileTypes(1, &spec);
        if (SUCCEEDED(dlg->Show(reinterpret_cast<HWND>(hwnd)))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR p = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                    out = text::toUtf8(p);
                    CoTaskMemFree(p);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return out;
}

void AppController::copyToClipboard(const std::string& textUtf8) {
    ImGui::SetClipboardText(textUtf8.c_str());
    pushToast("Copiado para a área de transferência.", ToastTone::Info, 2.0);
}

} // namespace crivo::ui
