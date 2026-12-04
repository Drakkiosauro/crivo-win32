// Covers Run/RunOnce (32/64-bit), Startup (.lnk), Tasks, Services, Winlogon, IFEO and WMI subscriptions.
#include "scanner/PersistenceScanner.hpp"

#include "core/Crypto.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <winsvc.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <unordered_set>

namespace crivo::scanner {

using nlohmann::json;

namespace {

struct ComInit {
    bool ok = false;
    ComInit() { ok = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)); }
    ~ComInit() { if (ok) CoUninitialize(); }
};

std::string searchOnPath(const std::string& name) {
    if (name.empty()) return {};
    wchar_t buf[MAX_PATH * 2]{};
    const DWORD len = SearchPathW(nullptr, text::toWide(name).c_str(), L".exe",
                                  static_cast<DWORD>(std::size(buf)), buf, nullptr);
    return (len > 0 && len < std::size(buf)) ? text::toUtf8(std::wstring_view(buf, len)) : std::string{};
}

void splitCommandLine(const std::string& raw, std::string& outExe, std::string& outArgs) {
    outExe.clear();
    outArgs.clear();
    const std::string s = text::trim(winpath::expandEnv(raw));
    if (s.empty()) return;

    if (s.front() == '"') {
        const size_t end = s.find('"', 1);
        if (end != std::string::npos) {
            outExe = s.substr(1, end - 1);
            if (end + 1 < s.size()) outArgs = text::trim(s.substr(end + 1));
            if (!winpath::fileExists(outExe)) {
                const std::string found = searchOnPath(outExe);
                if (!found.empty()) outExe = found;
            }
            return;
        }
    }

    if (winpath::fileExists(s)) {
        outExe = s;
        return;
    }

    size_t pos = 0;
    while ((pos = s.find(' ', pos)) != std::string::npos) {
        const std::string candidate = s.substr(0, pos);
        if (winpath::fileExists(candidate)) {
            outExe = candidate;
            outArgs = text::trim(s.substr(pos + 1));
            return;
        }
        ++pos;
    }

    const size_t sp = s.find(' ');
    const std::string tok = (sp == std::string::npos) ? s : s.substr(0, sp);
    outArgs = (sp == std::string::npos) ? std::string{} : text::trim(s.substr(sp + 1));
    const std::string found = searchOnPath(tok);
    outExe = found.empty() ? tok : found;
}

bool resolveShortcut(const std::string& lnkPath, std::string& outTarget, std::string& outArgs) {
    IShellLinkW* psl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW,
                                reinterpret_cast<void**>(&psl))) || !psl) {
        return false;
    }
    IPersistFile* ppf = nullptr;
    bool ok = false;
    if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
        if (SUCCEEDED(ppf->Load(text::toWide(lnkPath).c_str(), STGM_READ))) {
            wchar_t tgt[MAX_PATH * 2]{};
            wchar_t args[1024]{};
            if (SUCCEEDED(psl->GetPath(tgt, static_cast<int>(std::size(tgt)), nullptr, SLGP_RAWPATH)) && tgt[0]) {
                outTarget = winpath::expandEnv(text::toUtf8(tgt));
                ok = true;
            }
            if (SUCCEEDED(psl->GetArguments(args, static_cast<int>(std::size(args)))) && args[0]) {
                outArgs = text::toUtf8(args);
            }
        }
        ppf->Release();
    }
    psl->Release();
    return ok;
}

HKEY rootFromName(const std::string& name) noexcept {
    if (name == "HKCU") return HKEY_CURRENT_USER;
    if (name == "HKLM") return HKEY_LOCAL_MACHINE;
    return nullptr;
}

std::string newBackupId() {
    std::array<uint8_t, 5> rnd{};
    crypto::randomBytes(rnd.data(), rnd.size());
    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "pb_%lld_%s",
                  static_cast<long long>(text::nowUnixSeconds()),
                  text::toHexLower(rnd.data(), rnd.size()).c_str());
    return buf;
}

void walkTaskFolder(ITaskFolder* folder, std::vector<PersistenceItem>& out, const std::atomic<bool>* cancel) {
    if (!folder || (cancel && cancel->load(std::memory_order_relaxed))) return;

    BSTR bFolder = nullptr;
    std::string folderPath = "\\";
    if (SUCCEEDED(folder->get_Path(&bFolder)) && bFolder) {
        folderPath = text::toUtf8(bFolder);
        SysFreeString(bFolder);
    }

    IRegisteredTaskCollection* tasks = nullptr;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && tasks) {
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG i = 1; i <= count; ++i) {
            if (cancel && cancel->load(std::memory_order_relaxed)) break;
            VARIANT idx;
            VariantInit(&idx);
            idx.vt = VT_I4;
            idx.lVal = i;
            IRegisteredTask* task = nullptr;
            if (FAILED(tasks->get_Item(idx, &task)) || !task) continue;

            VARIANT_BOOL enabled = VARIANT_FALSE;
            task->get_Enabled(&enabled);
            if (enabled == VARIANT_TRUE) {
                BSTR bName = nullptr;
                std::string tName;
                if (SUCCEEDED(task->get_Name(&bName)) && bName) {
                    tName = text::toUtf8(bName);
                    SysFreeString(bName);
                }

                ITaskDefinition* def = nullptr;
                if (SUCCEEDED(task->get_Definition(&def)) && def) {
                    std::string author;
                    IRegistrationInfo* reg = nullptr;
                    if (SUCCEEDED(def->get_RegistrationInfo(&reg)) && reg) {
                        BSTR bAuth = nullptr;
                        if (SUCCEEDED(reg->get_Author(&bAuth)) && bAuth) {
                            author = text::toUtf8(bAuth);
                            SysFreeString(bAuth);
                        }
                        reg->Release();
                    }

                    IActionCollection* actions = nullptr;
                    if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
                        LONG ac = 0;
                        actions->get_Count(&ac);
                        for (LONG a = 1; a <= ac; ++a) {
                            IAction* act = nullptr;
                            if (FAILED(actions->get_Item(a, &act)) || !act) continue;
                            TASK_ACTION_TYPE type{};
                            if (SUCCEEDED(act->get_Type(&type)) && type == TASK_ACTION_EXEC) {
                                IExecAction* ex = nullptr;
                                if (SUCCEEDED(act->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&ex))) && ex) {
                                    BSTR bPath = nullptr, bArgs = nullptr;
                                    std::string exe, args;
                                    if (SUCCEEDED(ex->get_Path(&bPath)) && bPath) { exe = text::toUtf8(bPath); SysFreeString(bPath); }
                                    if (SUCCEEDED(ex->get_Arguments(&bArgs)) && bArgs) { args = text::toUtf8(bArgs); SysFreeString(bArgs); }
                                    ex->Release();

                                    if (!exe.empty()) {
                                        const std::string exp = text::trim(winpath::expandEnv(exe));
                                        const std::string lowExe = winpath::normalizeLower(exp);
                                        const bool inbox = text::toLowerAscii(folderPath).rfind("\\microsoft\\windows\\", 0) == 0;
                                        const bool sysBin = lowExe.find("\\windows\\system32\\") != std::string::npos ||
                                                            lowExe.find("\\windows\\syswow64\\") != std::string::npos;
                                        const std::string susp = PersistenceScanner::detectSuspiciousCommand(exp, args, exp + " " + args);
                                        if (!inbox || !sysBin || !susp.empty()) {
                                            PersistenceItem item;
                                            item.kind = PersistenceKind::ScheduledTask;
                                            item.sourceType = "Tarefa Agendada";
                                            item.location = folderPath;
                                            item.name = tName;
                                            item.author = author;
                                            item.arguments = args;
                                            item.commandLine = args.empty() ? exe : (exe + " " + args);
                                            item.canRemediate = true;
                                            std::string dummy;
                                            splitCommandLine(exe, item.resolvedPath, dummy);
                                            out.push_back(std::move(item));
                                        }
                                    }
                                }
                            }
                            act->Release();
                        }
                        actions->Release();
                    }
                    def->Release();
                }
            }
            task->Release();
        }
        tasks->Release();
    }

    ITaskFolderCollection* subs = nullptr;
    if (SUCCEEDED(folder->GetFolders(0, &subs)) && subs) {
        LONG sc = 0;
        subs->get_Count(&sc);
        for (LONG i = 1; i <= sc; ++i) {
            if (cancel && cancel->load(std::memory_order_relaxed)) break;
            VARIANT idx;
            VariantInit(&idx);
            idx.vt = VT_I4;
            idx.lVal = i;
            ITaskFolder* child = nullptr;
            if (SUCCEEDED(subs->get_Item(idx, &child)) && child) {
                walkTaskFolder(child, out, cancel);
                child->Release();
            }
        }
        subs->Release();
    }
}

bool setScheduledTaskEnabled(const std::string& folderPath, const std::string& taskName, bool enable, std::string& outErr) {
    ComInit com;
    ITaskService* svc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService,
                                reinterpret_cast<void**>(&svc))) || !svc) {
        outErr = "Não foi possível abrir o serviço Task Scheduler.";
        return false;
    }
    VARIANT empty;
    VariantInit(&empty);
    bool ok = false;
    if (SUCCEEDED(svc->Connect(empty, empty, empty, empty))) {
        ITaskFolder* fld = nullptr;
        BSTR bFld = SysAllocString(text::toWide(folderPath).c_str());
        if (SUCCEEDED(svc->GetFolder(bFld, &fld)) && fld) {
            IRegisteredTask* task = nullptr;
            BSTR bTask = SysAllocString(text::toWide(taskName).c_str());
            if (SUCCEEDED(fld->GetTask(bTask, &task)) && task) {
                const HRESULT hr = task->put_Enabled(enable ? VARIANT_TRUE : VARIANT_FALSE);
                ok = SUCCEEDED(hr);
                if (!ok) outErr = "Acesso negado ao alterar tarefa (tente abrir como Administrador).";
                task->Release();
            } else {
                outErr = "Tarefa não encontrada.";
            }
            SysFreeString(bTask);
            fld->Release();
        } else {
            outErr = "Pasta de tarefas não encontrada.";
        }
        SysFreeString(bFld);
    }
    svc->Release();
    return ok;
}

bool setServiceStartType(const std::string& serviceName, DWORD startType, DWORD* outPrevStart, std::string& outErr) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        outErr = "Sem permissão no Gerenciador de Serviços (" + winpath::formatWinError(GetLastError()) + ").";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, text::toWide(serviceName).c_str(), SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG);
    if (!svc) {
        outErr = "Não foi possível abrir o serviço (abra o Crivo como Administrador).";
        CloseServiceHandle(scm);
        return false;
    }

    if (outPrevStart) {
        DWORD needed = 0;
        QueryServiceConfigW(svc, nullptr, 0, &needed);
        if (needed > 0) {
            std::vector<BYTE> buf(needed);
            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
            if (QueryServiceConfigW(svc, cfg, needed, &needed)) {
                *outPrevStart = cfg->dwStartType;
            }
        }
    }

    const BOOL ok = ChangeServiceConfigW(
        svc, SERVICE_NO_CHANGE, startType, SERVICE_NO_CHANGE,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!ok) {
        outErr = "Falha ao alterar serviço (" + winpath::formatWinError(GetLastError()) + ").";
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != 0;
}

} // namespace

PersistenceScanner::PersistenceScanner(engine::FileAnalyzer& analyzer, std::string backupDirUtf8)
    : analyzer_(analyzer), backupDir_(std::move(backupDirUtf8)) {}

std::string PersistenceScanner::detectSuspiciousCommand(
    const std::string& exePath,
    const std::string& args,
    const std::string& fullCmd) {
    const std::string lowerExe = text::toLowerAscii(winpath::fileName(exePath));
    const std::string lowerCmd = text::toLowerAscii(fullCmd.empty() ? (exePath + " " + args) : fullCmd);

    static const std::vector<std::pair<std::string, std::string>> kFlags = {
        {text::joinParts({"-encoded", "command"}),    "comando PowerShell codificado"},
        {text::joinParts({" -en", "c "}),             "parâmetro codificado PowerShell"},
        {text::joinParts({"download", "string"}),     "carga remota em memória"},
        {text::joinParts({"invoke-", "expression"}),  "execução dinâmica de script"},
        {text::joinParts({"-windowstyle ", "hidden"}),"janela oculta"},
        {text::joinParts({" -w ", "hidden"}),         "janela oculta curta"},
        {text::joinParts({"frombase", "64string"}),   "decodificação Base64"},
        {text::joinParts({"mshta", " http"}),         "mshta remoto"},
        {text::joinParts({"certutil", " -urlcache"}), "certutil remoto"},
        {text::joinParts({"bitsadmin", " /transfer"}),"bitsadmin remoto"},
        {text::joinParts({"javascript", ":"}),        "script inline JS"},
        {text::joinParts({"vbscript", ":"}),          "script inline VBS"},
        {text::joinParts({"add-mp", "preference"}),   "exclusão do Defender"},
        {text::joinParts({"bypass", " -nop"}),        "bypass de política PS"}
    };

    std::vector<std::string> hits;
    for (const auto& [needle, label] : kFlags) {
        if (lowerCmd.find(needle) != std::string::npos) hits.push_back(label);
    }

    const bool scriptHost = lowerExe == "powershell.exe" || lowerExe == "pwsh.exe" ||
                            lowerExe == "wscript.exe" || lowerExe == "cscript.exe" ||
                            lowerExe == "mshta.exe" || lowerExe == "cmd.exe";
    if (scriptHost && hits.empty() && winpath::isHighRiskUserFolder(args)) {
        hits.push_back("interpretador rodando script em pasta temporária ou do usuário");
    }

    return text::joinPreview(hits, 4);
}

void PersistenceScanner::scanRunKey(
    void* rootKey,
    const char* rootName,
    const std::string& subKey,
    PersistenceKind kind,
    const char* label,
    uint32_t wowFlags,
    std::vector<PersistenceItem>& out) const {
    HKEY key = nullptr;
    if (RegOpenKeyExW(reinterpret_cast<HKEY>(rootKey), text::toWide(subKey).c_str(), 0, KEY_READ | wowFlags, &key) != ERROR_SUCCESS) {
        return;
    }

    DWORD count = 0, maxName = 0, maxData = 0;
    if (RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                         &count, &maxName, &maxData, nullptr, nullptr) == ERROR_SUCCESS) {
        std::vector<wchar_t> nameBuf(maxName + 2);
        std::vector<BYTE> dataBuf(maxData + 4);
        for (DWORD i = 0; i < count; ++i) {
            DWORD nLen = static_cast<DWORD>(nameBuf.size());
            DWORD dLen = static_cast<DWORD>(dataBuf.size());
            DWORD type = 0;
            if (RegEnumValueW(key, i, nameBuf.data(), &nLen, nullptr, &type, dataBuf.data(), &dLen) != ERROR_SUCCESS) continue;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;

            std::wstring raw(reinterpret_cast<const wchar_t*>(dataBuf.data()), dLen / sizeof(wchar_t));
            while (!raw.empty() && raw.back() == L'\0') raw.pop_back();

            PersistenceItem item;
            item.kind = kind;
            item.sourceType = label;
            item.registryRoot = rootName;
            item.registrySubKey = subKey;
            item.wow6432 = (wowFlags == KEY_WOW64_32KEY);
            item.location = std::string(rootName) + "\\" + subKey + (item.wow6432 ? " (32-bit)" : "");
            item.name = text::toUtf8(std::wstring_view(nameBuf.data(), nLen));
            item.commandLine = text::toUtf8(raw);
            item.canRemediate = true;
            splitCommandLine(item.commandLine, item.resolvedPath, item.arguments);
            out.push_back(std::move(item));
        }
    }
    RegCloseKey(key);
}

void PersistenceScanner::scanStartupFolder(const std::string& folder, const char* label, std::vector<PersistenceItem>& out) const {
    if (folder.empty()) return;
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileExW((text::toWide(folder) + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        const std::string name = text::toUtf8(fd.cFileName);
        if (text::toLowerAscii(name) == "desktop.ini") continue;

        const std::string full = folder + "\\" + name;
        PersistenceItem item;
        item.kind = PersistenceKind::StartupFolder;
        item.sourceType = "Startup";
        item.location = label;
        item.name = name;
        item.startupFilePath = full;
        item.commandLine = full;
        item.canRemediate = false; // Handled via Quarantine in the UI for safe recovery.

        if (winpath::extensionLower(name) == ".lnk") {
            std::string tgt, args;
            if (resolveShortcut(full, tgt, args) && !tgt.empty()) {
                item.resolvedPath = tgt;
                item.arguments = args;
                item.commandLine = args.empty() ? tgt : (tgt + " " + args);
            } else {
                item.resolvedPath = full;
            }
        } else {
            item.resolvedPath = full;
        }
        out.push_back(std::move(item));
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

void PersistenceScanner::scanScheduledTasks(std::vector<PersistenceItem>& out, const std::atomic<bool>* cancel) const {
    ITaskService* svc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService,
                                reinterpret_cast<void**>(&svc))) || !svc) {
        return;
    }
    VARIANT empty;
    VariantInit(&empty);
    if (SUCCEEDED(svc->Connect(empty, empty, empty, empty))) {
        ITaskFolder* root = nullptr;
        BSTR bRoot = SysAllocString(L"\\");
        if (SUCCEEDED(svc->GetFolder(bRoot, &root)) && root) {
            walkTaskFolder(root, out, cancel);
            root->Release();
        }
        SysFreeString(bRoot);
    }
    svc->Release();
}

void PersistenceScanner::scanServices(std::vector<PersistenceItem>& out, const std::atomic<bool>* cancel) const {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return;

    DWORD bytesNeeded = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                          nullptr, 0, &bytesNeeded, &count, &resume, nullptr);
    if (bytesNeeded == 0) {
        CloseServiceHandle(scm);
        return;
    }

    std::vector<BYTE> enumBuf(bytesNeeded);
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                               enumBuf.data(), bytesNeeded, &bytesNeeded, &count, &resume, nullptr)) {
        CloseServiceHandle(scm);
        return;
    }

    const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(enumBuf.data());
    std::vector<BYTE> cfgBuf(8192);

    for (DWORD i = 0; i < count; ++i) {
        if (cancel && cancel->load(std::memory_order_relaxed)) break;
        SC_HANDLE svc = OpenServiceW(scm, entries[i].lpServiceName, SERVICE_QUERY_CONFIG);
        if (!svc) continue;

        DWORD needed = 0;
        if (QueryServiceConfigW(svc, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data()),
                                static_cast<DWORD>(cfgBuf.size()), &needed)) {
            const auto* cfg = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
            if (cfg->dwStartType == SERVICE_AUTO_START && cfg->lpBinaryPathName && cfg->lpBinaryPathName[0]) {
                const std::string cmd = text::toUtf8(cfg->lpBinaryPathName);
                std::string exe, args;
                splitCommandLine(cmd, exe, args);
                const std::string low = winpath::normalizeLower(exe);
                const bool isSvchost = winpath::fileName(low) == "svchost.exe";
                const bool inSystem32 = low.find("\\windows\\system32\\") != std::string::npos;
                const std::string susp = detectSuspiciousCommand(exe, args, cmd);

                // Filter standard svchost/System32 OS services unless arguments look abnormal.
                if ((!isSvchost && !inSystem32) || !susp.empty()) {
                    PersistenceItem item;
                    item.kind = PersistenceKind::Service;
                    item.sourceType = "Serviço";
                    item.location = "SCM (Auto-Start)";
                    item.name = text::toUtf8(entries[i].lpServiceName);
                    item.commandLine = cmd;
                    item.resolvedPath = exe;
                    item.arguments = args;
                    item.canRemediate = true;
                    out.push_back(std::move(item));
                }
            }
        }
        CloseServiceHandle(svc);
    }

    CloseServiceHandle(scm);
}

void PersistenceScanner::scanWinlogon(std::vector<PersistenceItem>& out) const {
    const std::string sub = text::joinParts({"Software\\Microsoft\\Windows NT\\", "CurrentVersion", "\\Winlogon"});
    auto checkRoot = [&](HKEY root, const char* rootName) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(root, text::toWide(sub).c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) return;
        for (const wchar_t* valName : {L"Shell", L"Userinit"}) {
            wchar_t buf[1024]{};
            DWORD size = sizeof(buf) - sizeof(wchar_t);
            DWORD type = 0;
            if (RegQueryValueExW(key, valName, nullptr, &type, reinterpret_cast<BYTE*>(buf), &size) != ERROR_SUCCESS) continue;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
            const std::string val = text::trim(text::toUtf8(buf));
            if (val.empty()) continue;

            const std::string lo = text::toLowerAscii(val);
            const bool isDefaultShell = (wcscmp(valName, L"Shell") == 0) && (lo == "explorer.exe");
            const bool isDefaultUserinit = (wcscmp(valName, L"Userinit") == 0) &&
                (lo == "c:\\windows\\system32\\userinit.exe," || lo == "c:\\windows\\system32\\userinit.exe");
            if (isDefaultShell || isDefaultUserinit) continue;

            PersistenceItem item;
            item.kind = PersistenceKind::Winlogon;
            item.sourceType = "Winlogon";
            item.registryRoot = rootName;
            item.registrySubKey = sub;
            item.location = std::string(rootName) + "\\" + sub;
            item.name = text::toUtf8(valName);
            item.commandLine = val;
            splitCommandLine(val, item.resolvedPath, item.arguments);
            item.riskScore = 55;
            item.verdict = Verdict::Suspicious;
            item.reason = "Valor Winlogon diferente do padrão do Windows";
            out.push_back(std::move(item));
        }
        RegCloseKey(key);
    };
    checkRoot(HKEY_LOCAL_MACHINE, "HKLM");
    checkRoot(HKEY_CURRENT_USER, "HKCU");
}

void PersistenceScanner::scanIfeo(std::vector<PersistenceItem>& out) const {
    const std::string base = text::joinParts({
        "Software\\Microsoft\\Windows NT\\", "CurrentVersion", "\\Image File Execution Options"
    });
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, text::toWide(base).c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        return;
    }
    wchar_t subName[256]{};
    for (DWORD idx = 0;; ++idx) {
        DWORD nameLen = static_cast<DWORD>(std::size(subName));
        if (RegEnumKeyExW(root, idx, subName, &nameLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;

        HKEY child = nullptr;
        if (RegOpenKeyExW(root, subName, 0, KEY_READ | KEY_WOW64_64KEY, &child) != ERROR_SUCCESS) continue;
        wchar_t dbg[512]{};
        DWORD size = sizeof(dbg) - sizeof(wchar_t);
        DWORD type = 0;
        if (RegQueryValueExW(child, L"Debugger", nullptr, &type, reinterpret_cast<BYTE*>(dbg), &size) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ)) {
            const std::string cmd = text::trim(text::toUtf8(dbg));
            if (!cmd.empty()) {
                const std::string proc = text::toUtf8(std::wstring_view(subName, nameLen));
                PersistenceItem item;
                item.kind = PersistenceKind::IfeoDebugger;
                item.sourceType = "IFEO Debugger";
                item.registryRoot = "HKLM";
                item.registrySubKey = base + "\\" + proc;
                item.location = "HKLM\\...\\IFEO\\" + proc;
                item.name = "Debugger";
                item.commandLine = cmd;
                item.canRemediate = true;
                splitCommandLine(cmd, item.resolvedPath, item.arguments);
                out.push_back(std::move(item));
            }
        }
        RegCloseKey(child);
    }
    RegCloseKey(root);
}

void PersistenceScanner::scanWmiSubscriptions(std::vector<PersistenceItem>& out) const {
    IWbemLocator* locator = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator,
                                reinterpret_cast<void**>(&locator))) || !locator) {
        return;
    }

    IWbemServices* services = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    const HRESULT hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);
    if (FAILED(hr) || !services) {
        locator->Release();
        return;
    }

    CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

    auto queryClass = [&](const wchar_t* wql, const wchar_t* cmdProp, const char* tag) {
        IEnumWbemClassObject* enumerator = nullptr;
        BSTR lang = SysAllocString(L"WQL");
        BSTR query = SysAllocString(wql);
        if (SUCCEEDED(services->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator)) && enumerator) {
            IWbemClassObject* obj = nullptr;
            ULONG got = 0;
            while (enumerator->Next(2000, 1, &obj, &got) == WBEM_S_NO_ERROR && got == 1 && obj) {
                VARIANT vName, vCmd;
                VariantInit(&vName);
                VariantInit(&vCmd);
                obj->Get(L"Name", 0, &vName, nullptr, nullptr);
                obj->Get(cmdProp, 0, &vCmd, nullptr, nullptr);

                const std::string name = (vName.vt == VT_BSTR && vName.bstrVal) ? text::toUtf8(vName.bstrVal) : tag;
                const std::string cmd = (vCmd.vt == VT_BSTR && vCmd.bstrVal) ? text::toUtf8(vCmd.bstrVal) : "";
                if (!cmd.empty() && text::toLowerAscii(name) != "scm event log consumer") {
                    PersistenceItem item;
                    item.kind = PersistenceKind::WmiSubscription;
                    item.sourceType = "WMI";
                    item.location = std::string("ROOT\\subscription (") + tag + ")";
                    item.name = name;
                    item.commandLine = cmd;
                    splitCommandLine(cmd, item.resolvedPath, item.arguments);
                    out.push_back(std::move(item));
                }
                VariantClear(&vName);
                VariantClear(&vCmd);
                obj->Release();
            }
            enumerator->Release();
        }
        SysFreeString(lang);
        SysFreeString(query);
    };

    queryClass(L"SELECT Name, CommandLineTemplate FROM CommandLineEventConsumer", L"CommandLineTemplate", "CommandLine");
    queryClass(L"SELECT Name, ScriptText FROM ActiveScriptEventConsumer", L"ScriptText", "ActiveScript");

    services->Release();
    locator->Release();
}

void PersistenceScanner::evaluate(PersistenceItem& item) const {
    item.targetExists = winpath::fileExists(item.resolvedPath);
    const std::string suspCmd = detectSuspiciousCommand(item.resolvedPath, item.arguments, item.commandLine);
    item.suspiciousArgs = !suspCmd.empty();
    item.suspiciousLocation = winpath::isHighRiskUserFolder(item.resolvedPath);

    std::vector<std::string> notes;
    int score = item.riskScore; // Preserve baseline for Winlogon overrides.
    if (!item.reason.empty()) notes.push_back(item.reason);

    if (item.kind == PersistenceKind::WmiSubscription) {
        score = std::max(score, 52);
        notes.push_back("Assinatura WMI permanente ativa (raro fora de software corporativo)");
    } else if (item.kind == PersistenceKind::IfeoDebugger) {
        score = std::max(score, 40);
        notes.push_back("Redirecionamento IFEO Debugger configurado");
    }

    if (item.targetExists) {
        engine::AnalyzeOptions opts;
        opts.skipTrustedSigned = true;
        opts.scanArchives = false;
        opts.maxDeepScanBytes = 32u * 1024u * 1024u;

        const AnalysisResult ar = analyzer_.analyzeFile(item.resolvedPath, opts);
        item.signatureStatus = ar.signature.status;
        item.signerName = ar.signature.signerName;
        score = std::max(score, ar.riskScore);

        if (ar.verdict == Verdict::Whitelisted) {
            item.verdict = Verdict::Whitelisted;
            item.riskScore = 0;
            item.reason = "Alvo na whitelist";
            return;
        }
        if (ar.riskScore >= 20 && !ar.summary.empty()) {
            notes.push_back(ar.classification + ": " + ar.summary);
        }

        const bool signedOk = ar.signature.status == SignatureStatus::ValidTrustedVendor ||
                              ar.signature.status == SignatureStatus::ValidOther;
        if (item.suspiciousLocation && !signedOk) {
            score += 18;
            notes.push_back("Sem assinatura em pasta temporária ou do usuário");
        }
        if (winpath::isScriptExtension(winpath::extensionLower(item.resolvedPath))) {
            score += 14;
            notes.push_back("Execução direta de script na inicialização");
        }
    } else if (!item.resolvedPath.empty() && item.kind != PersistenceKind::WmiSubscription) {
        notes.push_back("Arquivo alvo ausente no disco");
    }

    if (item.suspiciousArgs) {
        score += 42;
        notes.push_back("Argumentos suspeitos: " + suspCmd);
    }

    item.riskScore = std::clamp(score, 0, 100);

    const bool canAutoTrust = !item.suspiciousArgs &&
                              item.kind != PersistenceKind::Winlogon &&
                              item.kind != PersistenceKind::WmiSubscription &&
                              item.signatureStatus == SignatureStatus::ValidTrustedVendor &&
                              item.riskScore < 50;
    if (canAutoTrust) {
        item.riskScore = 0;
        item.verdict = Verdict::Clean;
        item.reason = "Assinado por " + item.signerName;
        return;
    }

    if (item.riskScore >= 75) item.verdict = Verdict::ConfirmedThreat;
    else if (item.riskScore >= 50) item.verdict = Verdict::Suspicious;
    else if (item.riskScore >= 20) item.verdict = Verdict::ToolInfo;
    else item.verdict = Verdict::Clean;

    if (notes.empty()) {
        item.reason = !item.signerName.empty() ? ("Assinado por " + item.signerName) : "Sem alertas";
    } else {
        item.reason = text::joinPreview(notes, 3);
    }
}

std::vector<PersistenceItem> PersistenceScanner::runAudit(const std::atomic<bool>* cancel) const {
    ComInit com;
    std::vector<PersistenceItem> items;
    items.reserve(96);

    const std::string runKey = text::joinParts({"Software\\Microsoft\\Windows\\", "CurrentVersion", "\\Run"});
    const std::string runOnceKey = text::joinParts({"Software\\Microsoft\\Windows\\", "CurrentVersion", "\\RunOnce"});

    scanRunKey(HKEY_CURRENT_USER,  "HKCU", runKey,     PersistenceKind::RegistryRun,     "Registry Run",     KEY_WOW64_64KEY, items);
    scanRunKey(HKEY_CURRENT_USER,  "HKCU", runOnceKey, PersistenceKind::RegistryRunOnce, "Registry RunOnce", KEY_WOW64_64KEY, items);
    scanRunKey(HKEY_LOCAL_MACHINE, "HKLM", runKey,     PersistenceKind::RegistryRun,     "Registry Run",     KEY_WOW64_64KEY, items);
    scanRunKey(HKEY_LOCAL_MACHINE, "HKLM", runKey,     PersistenceKind::RegistryRun,     "Registry Run",     KEY_WOW64_32KEY, items);
    scanRunKey(HKEY_LOCAL_MACHINE, "HKLM", runOnceKey, PersistenceKind::RegistryRunOnce, "Registry RunOnce", KEY_WOW64_64KEY, items);
    scanRunKey(HKEY_LOCAL_MACHINE, "HKLM", runOnceKey, PersistenceKind::RegistryRunOnce, "Registry RunOnce", KEY_WOW64_32KEY, items);

    scanStartupFolder(winpath::knownFolder(FOLDERID_Startup), "Startup (usuário)", items);
    scanStartupFolder(winpath::knownFolder(FOLDERID_CommonStartup), "Startup (global)", items);

    if (!cancel || !cancel->load(std::memory_order_relaxed)) scanScheduledTasks(items, cancel);
    if (!cancel || !cancel->load(std::memory_order_relaxed)) scanServices(items, cancel);
    if (!cancel || !cancel->load(std::memory_order_relaxed)) scanWinlogon(items);
    if (!cancel || !cancel->load(std::memory_order_relaxed)) scanIfeo(items);
    if (!cancel || !cancel->load(std::memory_order_relaxed)) scanWmiSubscriptions(items);

    std::unordered_set<std::string> seen;
    std::erase_if(items, [&](const PersistenceItem& it) {
        return !seen.insert(text::toLowerAscii(it.sourceType + "|" + it.location + "|" + it.name + "|" + it.commandLine)).second;
    });

    for (auto& it : items) {
        if (cancel && cancel->load(std::memory_order_relaxed)) break;
        evaluate(it);
    }

    std::stable_sort(items.begin(), items.end(), [](const PersistenceItem& a, const PersistenceItem& b) {
        if (a.riskScore != b.riskScore) return a.riskScore > b.riskScore;
        return text::toLowerAscii(a.name) < text::toLowerAscii(b.name);
    });
    return items;
}

bool PersistenceScanner::saveBackup(const PersistenceBackup& b) const {
    const std::filesystem::path dir(text::toWide(backupDir_));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    json j = {
        {"id", b.id},
        {"kind", static_cast<int>(b.kind)},
        {"sourceType", b.sourceType},
        {"location", b.location},
        {"registryRoot", b.registryRoot},
        {"registrySubKey", b.registrySubKey},
        {"wow6432", b.wow6432},
        {"name", b.name},
        {"valueData", b.valueData},
        {"valueType", b.valueType},
        {"actionTaken", b.actionTaken},
        {"createdAtUnix", b.createdAtUnix}
    };

    const std::filesystem::path dst = dir / text::toWide(b.id + ".json");
    std::ofstream ofs(dst, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs << j.dump(2);
    return ofs.good();
}

PersistenceOpResult PersistenceScanner::remediate(const PersistenceItem& item) const {
    PersistenceBackup b;
    b.id = newBackupId();
    b.kind = item.kind;
    b.sourceType = item.sourceType;
    b.location = item.location;
    b.registryRoot = item.registryRoot;
    b.registrySubKey = item.registrySubKey;
    b.wow6432 = item.wow6432;
    b.name = item.name;
    b.valueData = item.commandLine;
    b.createdAtUnix = text::nowUnixSeconds();

    if (item.kind == PersistenceKind::RegistryRun ||
        item.kind == PersistenceKind::RegistryRunOnce ||
        item.kind == PersistenceKind::IfeoDebugger) {
        HKEY root = rootFromName(item.registryRoot);
        const DWORD wow = item.wow6432 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
        HKEY key = nullptr;
        const LONG openErr = RegOpenKeyExW(root, text::toWide(item.registrySubKey).c_str(),
                                           0, KEY_QUERY_VALUE | KEY_SET_VALUE | wow, &key);
        if (openErr != ERROR_SUCCESS) {
            return {false, "Sem permissão para alterar o Registro (tente abrir como Administrador)."};
        }

        DWORD type = REG_SZ;
        DWORD len = 0;
        const std::wstring wName = text::toWide(item.name);
        RegQueryValueExW(key, wName.c_str(), nullptr, &type, nullptr, &len);
        b.valueType = type;
        b.actionTaken = "removed";

        if (!saveBackup(b)) {
            RegCloseKey(key);
            return {false, "Falha ao gravar backup antes de remover a chave."};
        }

        const LONG delErr = RegDeleteValueW(key, wName.c_str());
        RegCloseKey(key);
        if (delErr != ERROR_SUCCESS) {
            deleteBackup(b.id);
            return {false, "Falha ao remover valor (" + winpath::formatWinError(static_cast<uint32_t>(delErr)) + ")."};
        }
        return {true, "Entrada removida do Registro (backup salvo para restaurar)."};
    }

    if (item.kind == PersistenceKind::ScheduledTask) {
        std::string err;
        if (!setScheduledTaskEnabled(item.location, item.name, false, err)) {
            return {false, err};
        }
        b.actionTaken = "disabled";
        saveBackup(b);
        return {true, "Tarefa agendada desativada (pode reativar na aba Backups)."};
    }

    if (item.kind == PersistenceKind::Service) {
        DWORD prevStart = SERVICE_AUTO_START;
        std::string err;
        if (!setServiceStartType(item.name, SERVICE_DISABLED, &prevStart, err)) {
            return {false, err};
        }
        b.valueType = prevStart;
        b.actionTaken = "disabled";
        saveBackup(b);
        return {true, "Serviço desativado (pode reativar na aba Backups)."};
    }

    return {false, "Para este tipo de persistência, revise manualmente ou isole o arquivo alvo na Quarentena."};
}

std::vector<PersistenceBackup> PersistenceScanner::listBackups() const {
    std::vector<PersistenceBackup> out;
    const std::filesystem::path dir(text::toWide(backupDir_));
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) return out;

    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (text::toLowerAscii(text::toUtf8(entry.path().extension().wstring())) != ".json") continue;
        std::ifstream ifs(entry.path(), std::ios::binary);
        if (!ifs.is_open()) continue;
        try {
            json j;
            ifs >> j;
            PersistenceBackup b;
            b.id = j.value("id", "");
            b.kind = static_cast<PersistenceKind>(j.value("kind", 0));
            b.sourceType = j.value("sourceType", "");
            b.location = j.value("location", "");
            b.registryRoot = j.value("registryRoot", "");
            b.registrySubKey = j.value("registrySubKey", "");
            b.wow6432 = j.value("wow6432", false);
            b.name = j.value("name", "");
            b.valueData = j.value("valueData", "");
            b.valueType = j.value("valueType", 1u);
            b.actionTaken = j.value("actionTaken", "");
            b.createdAtUnix = j.value("createdAtUnix", int64_t{0});
            if (!b.id.empty()) out.push_back(std::move(b));
        } catch (const json::exception&) {
        }
    }

    std::sort(out.begin(), out.end(), [](const PersistenceBackup& a, const PersistenceBackup& b) {
        return a.createdAtUnix > b.createdAtUnix;
    });
    return out;
}

PersistenceOpResult PersistenceScanner::restoreBackup(const std::string& backupId) const {
    const auto all = listBackups();
    const auto it = std::find_if(all.begin(), all.end(), [&](const PersistenceBackup& b) { return b.id == backupId; });
    if (it == all.end()) return {false, "Backup não encontrado."};
    const PersistenceBackup& b = *it;

    if (b.kind == PersistenceKind::RegistryRun ||
        b.kind == PersistenceKind::RegistryRunOnce ||
        b.kind == PersistenceKind::IfeoDebugger) {
        HKEY root = rootFromName(b.registryRoot);
        const DWORD wow = b.wow6432 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
        HKEY key = nullptr;
        if (RegCreateKeyExW(root, text::toWide(b.registrySubKey).c_str(), 0, nullptr, 0,
                            KEY_SET_VALUE | wow, nullptr, &key, nullptr) != ERROR_SUCCESS) {
            return {false, "Sem permissão para gravar no Registro."};
        }
        const std::wstring wVal = text::toWide(b.valueData);
        const DWORD bytes = static_cast<DWORD>((wVal.size() + 1) * sizeof(wchar_t));
        const LONG err = RegSetValueExW(key, text::toWide(b.name).c_str(), 0, b.valueType,
                                        reinterpret_cast<const BYTE*>(wVal.c_str()), bytes);
        RegCloseKey(key);
        if (err != ERROR_SUCCESS) {
            return {false, "Erro ao restaurar chave (" + winpath::formatWinError(static_cast<uint32_t>(err)) + ")."};
        }
        deleteBackup(b.id);
        return {true, "Valor restaurado no Registro."};
    }

    if (b.kind == PersistenceKind::ScheduledTask) {
        std::string err;
        if (!setScheduledTaskEnabled(b.location, b.name, true, err)) return {false, err};
        deleteBackup(b.id);
        return {true, "Tarefa agendada reativada."};
    }

    if (b.kind == PersistenceKind::Service) {
        std::string err;
        if (!setServiceStartType(b.name, b.valueType ? b.valueType : SERVICE_AUTO_START, nullptr, err)) {
            return {false, err};
        }
        deleteBackup(b.id);
        return {true, "Serviço restaurado."};
    }

    return {false, "Tipo de backup não suportado para restauração automática."};
}

PersistenceOpResult PersistenceScanner::deleteBackup(const std::string& backupId) const {
    const std::filesystem::path target = std::filesystem::path(text::toWide(backupDir_)) / text::toWide(backupId + ".json");
    std::error_code ec;
    if (std::filesystem::remove(target, ec) || !std::filesystem::exists(target, ec)) {
        return {true, "Backup removido."};
    }
    return {false, "Não foi possível apagar o arquivo de backup."};
}

} // namespace crivo::scanner
