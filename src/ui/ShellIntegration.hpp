// Windows System Tray icon, popup menu, balloon alerts and HKCU Explorer context menu.
#pragma once

#include <windows.h>
#include <string>

namespace crivo::ui {

inline constexpr UINT kTrayCallbackMsg = WM_APP + 101;
inline constexpr UINT kTrayCmdOpen = 4001;
inline constexpr UINT kTrayCmdQuickScan = 4002;
inline constexpr UINT kTrayCmdToggleWatchdog = 4003;
inline constexpr UINT kTrayCmdExit = 4004;

class TrayIcon {
public:
    ~TrayIcon();

    bool install(HWND hwnd, HICON icon);
    void remove();
    void setTooltip(const std::string& textUtf8);
    void showBalloon(const std::string& titleUtf8, const std::string& bodyUtf8, bool warning);
    void showContextMenu(HWND hwnd, bool watchdogRunning) const;

private:
    HWND hwnd_ = nullptr;
    bool installed_ = false;
};

namespace shell {

// Registers or removes "Analisar com Crivo" under HKCU\Software\Classes\*\shell (no UAC needed).
bool isContextMenuRegistered();
bool setContextMenuRegistered(bool enable, std::string* outError = nullptr);

} // namespace shell

} // namespace crivo::ui
