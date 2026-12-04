// Manages DX11 FLIP_DISCARD presentation, custom borderless hit-testing and System Tray routing.
#include "ui/WindowApp.hpp"

#include "core/Text.hpp"
#include "resource.h"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"
#include "ui/Views.hpp"

#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>
#undef IsMaximized
#undef IsMinimized

#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

#include <algorithm>
#include <cstdio>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace crivo::ui {

namespace {

constexpr wchar_t kClassName[] = L"CrivoBorderlessWindow";

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef WM_COPYGLOBALDATA
#define WM_COPYGLOBALDATA 0x0049
#endif

void configureDwm(HWND hwnd) {
    const BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    const DWORD round = 2; // DWMWCP_ROUND on Windows 11
    DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &round, sizeof(round));
    const COLORREF border = RGB(0x24, 0x2A, 0x35);
    DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &border, sizeof(border));
    const MARGINS shadow{0, 0, 0, 1};
    DwmExtendFrameIntoClientArea(hwnd, &shadow);
}

} // namespace

WindowApp::~WindowApp() {
    shutdown();
}

bool WindowApp::init(HINSTANCE instance, AppController& controller, int width, int height) {
    instance_ = instance;
    app_ = &controller;

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    iconLarge_ = static_cast<HICON>(LoadImageW(instance_, MAKEINTRESOURCEW(IDI_CRIVO_ICON), IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR));
    iconSmall_ = static_cast<HICON>(LoadImageW(instance_, MAKEINTRESOURCEW(IDI_CRIVO_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
    wc.lpfnWndProc = &WindowApp::wndProcThunk;
    wc.hInstance = instance_;
    wc.hIcon = iconLarge_;
    wc.hIconSm = iconSmall_;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(0x0C, 0x0E, 0x11));
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    dpi_ = std::max(1.0f, static_cast<float>(GetDpiForSystem()) / 96.0f);
    RECT work{0, 0, 1920, 1080};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int winW = std::min<int>(static_cast<int>(width * dpi_), work.right - work.left);
    const int winH = std::min<int>(static_cast<int>(height * dpi_), work.bottom - work.top);
    const int posX = work.left + std::max(0L, ((work.right - work.left) - winW) / 2);
    const int posY = work.top + std::max(0L, ((work.bottom - work.top) - winH) / 2);

    const DWORD style = WS_POPUP | WS_THICKFRAME | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
    hwnd_ = CreateWindowExW(
        WS_EX_APPWINDOW | WS_EX_ACCEPTFILES,
        kClassName, L"Crivo", style,
        posX, posY, winW, winH,
        nullptr, nullptr, instance_, this);
    if (!hwnd_) return false;

    app_->hwnd = hwnd_;
    ChangeWindowMessageFilterEx(hwnd_, WM_DROPFILES, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(hwnd_, WM_COPYDATA, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(hwnd_, WM_COPYGLOBALDATA, MSGFLT_ALLOW, nullptr);
    DragAcceptFiles(hwnd_, TRUE);

    configureDwm(hwnd_);

    const UINT winDpi = GetDpiForWindow(hwnd_);
    if (winDpi > 0) dpi_ = static_cast<float>(winDpi) / 96.0f;
    app_->dpi = dpi_;

    if (!initD3D(hwnd_)) {
        releaseD3D();
        return false;
    }

    app_->textures.loadAll(instance_, device_);

    tray_.install(hwnd_, iconSmall_ ? iconSmall_ : iconLarge_);
    app_->setTrayBalloonHandler([this](const std::string& title, const std::string& body, bool warn) {
        tray_.showBalloon(title, body, warn);
    });

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.IniFilename = nullptr;

    applyTheme(dpi_);
    loadFonts(app_->fonts, dpi_);

    ImGui_ImplWin32_Init(hwnd_);
    ImGui_ImplDX11_Init(device_, ctx_);

    SetWindowPos(hwnd_, nullptr, 0, 0, 0, 0,
                 SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(hwnd_, SW_SHOWDEFAULT);
    UpdateWindow(hwnd_);
    return true;
}

int WindowApp::run() {
    MSG msg{};
    bool running = true;
    while (running) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) running = false;
        }
        if (!running) break;

        app_->tick();

        if (!IsWindowVisible(hwnd_) || IsIconic(hwnd_)) {
            Sleep(60);
            continue;
        }

        if (occluded_ && swapChain_->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
            Sleep(25);
            continue;
        }
        occluded_ = false;

        if (resizeW_ != 0 && resizeH_ != 0) {
            releaseBackBufferRtv();
            swapChain_->ResizeBuffers(0, resizeW_, resizeH_, DXGI_FORMAT_UNKNOWN, 0);
            resizeW_ = 0;
            resizeH_ = 0;
            createBackBufferRtv();
        }

        if (fontsDirty_) {
            fontsDirty_ = false;
            ImGui_ImplDX11_InvalidateDeviceObjects();
            applyTheme(dpi_);
            loadFonts(app_->fonts, dpi_);
            ImGui_ImplDX11_CreateDeviceObjects();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        renderShell(*app_, *this);

        ImGui::Render();
        const float bg[4] = { palette::BgMain.x, palette::BgMain.y, palette::BgMain.z, 1.0f };
        ctx_->OMSetRenderTargets(1, &rtv_, nullptr);
        ctx_->ClearRenderTargetView(rtv_, bg);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        occluded_ = (swapChain_->Present(1, 0) == DXGI_STATUS_OCCLUDED);
    }
    return static_cast<int>(msg.wParam);
}

void WindowApp::shutdown() {
    tray_.remove();
    if (app_) {
        app_->setTrayBalloonHandler(nullptr);
        app_->textures.releaseAll();
    }
    if (ImGui::GetCurrentContext()) {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
    }
    releaseD3D();
    if (hwnd_) { DestroyWindow(hwnd_); hwnd_ = nullptr; }
    if (instance_) { UnregisterClassW(kClassName, instance_); instance_ = nullptr; }
    if (iconLarge_) { DestroyIcon(iconLarge_); iconLarge_ = nullptr; }
    if (iconSmall_) { DestroyIcon(iconSmall_); iconSmall_ = nullptr; }
}

void WindowApp::restoreFromTray() {
    if (!hwnd_) return;
    ShowWindow(hwnd_, SW_SHOW);
    if (IsIconic(hwnd_)) ShowWindow(hwnd_, SW_RESTORE);
    SetForegroundWindow(hwnd_);
}

void WindowApp::minimize() {
    if (!hwnd_) return;
    if (app_ && app_->config().snapshot().minimizeToTray && app_->isWatchdogRunning()) {
        ShowWindow(hwnd_, SW_HIDE);
        tray_.setTooltip("Crivo - monitorando pastas");
    } else {
        ShowWindow(hwnd_, SW_MINIMIZE);
    }
}

void WindowApp::toggleMaximize() {
    if (hwnd_) ShowWindow(hwnd_, isWindowMaximized() ? SW_RESTORE : SW_MAXIMIZE);
}

void WindowApp::requestClose() {
    if (hwnd_) PostMessageW(hwnd_, WM_CLOSE, 0, 0);
}

void WindowApp::forceQuit() {
    allowExit_ = true;
    if (hwnd_) PostMessageW(hwnd_, WM_CLOSE, 0, 0);
}

bool WindowApp::isWindowMaximized() const noexcept {
    if (!hwnd_) return false;
    WINDOWPLACEMENT wp{sizeof(wp)};
    return GetWindowPlacement(hwnd_, &wp) && wp.showCmd == SW_MAXIMIZE;
}

void WindowApp::updateDpi(UINT newDpi) {
    if (newDpi == 0) return;
    dpi_ = std::clamp(static_cast<float>(newDpi) / 96.0f, 1.0f, 3.0f);
    if (app_) app_->dpi = dpi_;
    fontsDirty_ = true;
}

bool WindowApp::initD3D(HWND hwnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate = {60, 1};
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;

    D3D_FEATURE_LEVEL fl{};
    const D3D_FEATURE_LEVEL levels[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2,
        D3D11_SDK_VERSION, &sd, &swapChain_, &device_, &fl, &ctx_);
    if (FAILED(hr)) {
        sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2,
            D3D11_SDK_VERSION, &sd, &swapChain_, &device_, &fl, &ctx_);
    }
    if (FAILED(hr)) {
        sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 2,
            D3D11_SDK_VERSION, &sd, &swapChain_, &device_, &fl, &ctx_);
    }
    if (FAILED(hr)) return false;

    createBackBufferRtv();
    return true;
}

void WindowApp::releaseD3D() {
    releaseBackBufferRtv();
    if (swapChain_) { swapChain_->Release(); swapChain_ = nullptr; }
    if (ctx_)       { ctx_->Release(); ctx_ = nullptr; }
    if (device_)    { device_->Release(); device_ = nullptr; }
}

void WindowApp::createBackBufferRtv() {
    ID3D11Texture2D* back = nullptr;
    if (SUCCEEDED(swapChain_->GetBuffer(0, IID_PPV_ARGS(&back))) && back) {
        device_->CreateRenderTargetView(back, nullptr, &rtv_);
        back->Release();
    }
}

void WindowApp::releaseBackBufferRtv() {
    if (rtv_) { rtv_->Release(); rtv_ = nullptr; }
}

LRESULT CALLBACK WindowApp::wndProcThunk(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    WindowApp* self = nullptr;
    if (msg == WM_NCCREATE) {
        self = static_cast<WindowApp*>(reinterpret_cast<const CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<WindowApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    return self ? self->handleMessage(hwnd, msg, wp, lp) : DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT WindowApp::handleMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (ImGui::GetCurrentContext() && ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp, lp)) {
        return 1;
    }

    switch (msg) {
        case WM_NCCALCSIZE:
            if (wp == TRUE) {
                auto* params = reinterpret_cast<NCCALCSIZE_PARAMS*>(lp);
                WINDOWPLACEMENT placement{sizeof(placement)};
                if (GetWindowPlacement(hwnd, &placement) && placement.showCmd == SW_MAXIMIZE) {
                    MONITORINFO mi{sizeof(mi)};
                    if (GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi)) {
                        params->rgrc[0] = mi.rcWork;
                    }
                }
                return 0;
            }
            break;

        case WM_NCHITTEST: {
            const POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
            RECT r{};
            GetWindowRect(hwnd, &r);
            const int edge = static_cast<int>(6.0f * dpi_);
            if (!isWindowMaximized()) {
                const bool l = pt.x < r.left + edge;
                const bool ri = pt.x >= r.right - edge;
                const bool t = pt.y < r.top + edge;
                const bool b = pt.y >= r.bottom - edge;
                if (t && l) return HTTOPLEFT;
                if (t && ri) return HTTOPRIGHT;
                if (b && l) return HTBOTTOMLEFT;
                if (b && ri) return HTBOTTOMRIGHT;
                if (l) return HTLEFT;
                if (ri) return HTRIGHT;
                if (t) return HTTOP;
                if (b) return HTBOTTOM;
            }
            const int rx = pt.x - r.left;
            const int ry = pt.y - r.top;
            if (ry >= 0 && ry < static_cast<int>(titlebarHeight()) &&
                rx < (r.right - r.left - static_cast<int>(controlsWidth()))) {
                return HTCAPTION;
            }
            return HTCLIENT;
        }

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            mmi->ptMinTrackSize.x = static_cast<LONG>(1020.0f * dpi_);
            mmi->ptMinTrackSize.y = static_cast<LONG>(640.0f * dpi_);
            return 0;
        }

        case WM_SIZE:
            if (wp != SIZE_MINIMIZED) {
                resizeW_ = LOWORD(lp);
                resizeH_ = HIWORD(lp);
            }
            return 0;

        case WM_DPICHANGED: {
            updateDpi(HIWORD(wp));
            if (const auto* s = reinterpret_cast<const RECT*>(lp)) {
                SetWindowPos(hwnd, nullptr, s->left, s->top, s->right - s->left, s->bottom - s->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            return 0;
        }

        case WM_DROPFILES: {
            HDROP drop = reinterpret_cast<HDROP>(wp);
            if (DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0) > 0 && app_) {
                const UINT len = DragQueryFileW(drop, 0, nullptr, 0);
                if (len > 0) {
                    std::wstring pathW(len + 1, L'\0');
                    DragQueryFileW(drop, 0, pathW.data(), len + 1);
                    pathW.resize(wcslen(pathW.c_str()));
                    const std::string utf8 = text::toUtf8(pathW);
                    const DWORD attrs = GetFileAttributesW(pathW.c_str());
                    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                        std::snprintf(app_->customFolderBuf, sizeof(app_->customFolderBuf), "%s", utf8.c_str());
                        app_->scanScopeIdx = 3;
                        app_->activeTab = NavTab::Scanner;
                        app_->pushToast("Pasta carregada no Scanner.", ToastTone::Info);
                    } else {
                        app_->inspectInXRay(utf8, true);
                    }
                }
            }
            DragFinish(drop);
            return 0;
        }

        case kTrayCallbackMsg:
            if (lp == WM_LBUTTONDBLCLK) {
                restoreFromTray();
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                tray_.showContextMenu(hwnd, app_ && app_->isWatchdogRunning());
            }
            return 0;

        case WM_COMMAND:
            switch (LOWORD(wp)) {
                case kTrayCmdOpen:
                    restoreFromTray();
                    return 0;
                case kTrayCmdQuickScan:
                    restoreFromTray();
                    if (app_) app_->startScan(ScanScope::Quick);
                    return 0;
                case kTrayCmdToggleWatchdog:
                    if (app_) app_->setWatchdog(!app_->isWatchdogRunning());
                    return 0;
                case kTrayCmdExit:
                    forceQuit();
                    return 0;
            }
            break;

        case WM_SYSCOMMAND:
            if ((wp & 0xFFF0) == SC_KEYMENU) return 0;
            break;

        case WM_ERASEBKGND:
            return 1;

        case WM_CLOSE:
            if (!allowExit_ && app_ && app_->isWatchdogRunning() && app_->config().snapshot().minimizeToTray) {
                ShowWindow(hwnd, SW_HIDE);
                tray_.showBalloon("Crivo continua na bandeja", "Monitor de pastas ativo em segundo plano.", false);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace crivo::ui
