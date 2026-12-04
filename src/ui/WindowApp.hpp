// Borderless Win32 + DirectX 11 window host with DPI scaling, DWM chrome, drag-and-drop and tray.
#pragma once

#include "ui/ShellIntegration.hpp"

#include <windows.h>
#include <d3d11.h>

namespace crivo::ui {

class AppController;

class WindowApp {
public:
    WindowApp() = default;
    ~WindowApp();

    WindowApp(const WindowApp&) = delete;
    WindowApp& operator=(const WindowApp&) = delete;

    bool init(HINSTANCE instance, AppController& controller, int width = 1320, int height = 820);
    int run();
    void shutdown();

    void restoreFromTray();
    void minimize();
    void toggleMaximize();
    void requestClose();
    void forceQuit();
    bool isWindowMaximized() const noexcept;

    float titlebarHeight() const noexcept { return 42.0f * dpi_; }
    float controlsWidth() const noexcept { return 138.0f * dpi_; }

private:
    static LRESULT CALLBACK wndProcThunk(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    LRESULT handleMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

    bool initD3D(HWND hwnd);
    void releaseD3D();
    void createBackBufferRtv();
    void releaseBackBufferRtv();
    void updateDpi(UINT newDpi);

    HINSTANCE instance_ = nullptr;
    HWND hwnd_ = nullptr;
    HICON iconLarge_ = nullptr;
    HICON iconSmall_ = nullptr;
    AppController* app_ = nullptr;
    TrayIcon tray_;

    ID3D11Device* device_ = nullptr;
    ID3D11DeviceContext* ctx_ = nullptr;
    IDXGISwapChain* swapChain_ = nullptr;
    ID3D11RenderTargetView* rtv_ = nullptr;

    UINT resizeW_ = 0;
    UINT resizeH_ = 0;
    bool occluded_ = false;
    bool fontsDirty_ = false;
    bool allowExit_ = false;
    float dpi_ = 1.0f;
};

} // namespace crivo::ui
