// Shell_NotifyIconW tray lifecycle and per-user Explorer file context menu registration.
#include "ui/ShellIntegration.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <shellapi.h>
#include <algorithm>
#include <cwchar>

namespace crivo::ui {

namespace {

constexpr UINT kTrayUid = 1;
constexpr const wchar_t* kCtxKey = L"Software\\Classes\\*\\shell\\CrivoInspect";
constexpr const wchar_t* kCtxCmdKey = L"Software\\Classes\\*\\shell\\CrivoInspect\\command";

void copyWideBounded(wchar_t* dst, size_t dstChars, const std::wstring& src) {
    if (dstChars == 0) return;
    const size_t n = std::min(dstChars - 1, src.size());
    wmemcpy(dst, src.data(), n);
    dst[n] = L'\0';
}

} // namespace

TrayIcon::~TrayIcon() {
    remove();
}

bool TrayIcon::install(HWND hwnd, HICON icon) {
    if (installed_) return true;
    hwnd_ = hwnd;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = kTrayUid;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = kTrayCallbackMsg;
    nid.hIcon = icon;
    copyWideBounded(nid.szTip, std::size(nid.szTip), L"Crivo");
    installed_ = (Shell_NotifyIconW(NIM_ADD, &nid) != FALSE);
    return installed_;
}

void TrayIcon::remove() {
    if (!installed_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = kTrayUid;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    installed_ = false;
    hwnd_ = nullptr;
}

void TrayIcon::setTooltip(const std::string& textUtf8) {
    if (!installed_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = kTrayUid;
    nid.uFlags = NIF_TIP;
    copyWideBounded(nid.szTip, std::size(nid.szTip), text::toWide(textUtf8));
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void TrayIcon::showBalloon(const std::string& titleUtf8, const std::string& bodyUtf8, bool warning) {
    if (!installed_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd_;
    nid.uID = kTrayUid;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = warning ? NIIF_WARNING : NIIF_INFO;
    copyWideBounded(nid.szInfoTitle, std::size(nid.szInfoTitle), text::toWide(titleUtf8));
    copyWideBounded(nid.szInfo, std::size(nid.szInfo), text::toWide(bodyUtf8));
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void TrayIcon::showContextMenu(HWND hwnd, bool watchdogRunning) const {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, kTrayCmdOpen, L"Abrir Crivo");
    AppendMenuW(menu, MF_STRING, kTrayCmdQuickScan, L"Iniciar scan rápido");
    AppendMenuW(menu, MF_STRING | (watchdogRunning ? MF_CHECKED : 0), kTrayCmdToggleWatchdog, L"Monitor de pastas ativo");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kTrayCmdExit, L"Sair");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, nullptr);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

namespace shell {

bool isContextMenuRegistered() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kCtxCmdKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

bool setContextMenuRegistered(bool enable, std::string* outError) {
    if (!enable) {
        const LONG err = RegDeleteTreeW(HKEY_CURRENT_USER, kCtxKey);
        if (err != ERROR_SUCCESS && err != ERROR_FILE_NOT_FOUND) {
            if (outError) *outError = "Erro ao remover chave (" + winpath::formatWinError(static_cast<uint32_t>(err)) + ").";
            return false;
        }
        return true;
    }

    const std::wstring exe = text::toWide(winpath::executablePath());
    if (exe.empty()) {
        if (outError) *outError = "Caminho do executável não encontrado.";
        return false;
    }

    HKEY root = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kCtxKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &root, nullptr) != ERROR_SUCCESS) {
        if (outError) *outError = "Falha ao gravar no HKCU.";
        return false;
    }
    const std::wstring label = L"Analisar com Crivo";
    const std::wstring iconVal = L"\"" + exe + L"\",0";
    RegSetValueExW(root, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(label.c_str()),
                   static_cast<DWORD>((label.size() + 1) * sizeof(wchar_t)));
    RegSetValueExW(root, L"Icon", 0, REG_SZ, reinterpret_cast<const BYTE*>(iconVal.c_str()),
                   static_cast<DWORD>((iconVal.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(root);

    HKEY cmd = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kCtxCmdKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &cmd, nullptr) != ERROR_SUCCESS) {
        if (outError) *outError = "Falha ao gravar comando do menu.";
        return false;
    }
    const std::wstring cmdLine = L"\"" + exe + L"\" \"%1\"";
    RegSetValueExW(cmd, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(cmdLine.c_str()),
                   static_cast<DWORD>((cmdLine.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(cmd);
    return true;
}

} // namespace shell

} // namespace crivo::ui
