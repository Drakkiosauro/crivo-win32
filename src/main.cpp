// Win32 entry point initializing COM STA, core controller and the DX11 window loop.
#include "core/Text.hpp"
#include "ui/AppController.hpp"
#include "ui/WindowApp.hpp"

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR cmdLine, int) {
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    int exitCode = 0;
    {
        crivo::ui::AppController controller;
        crivo::ui::WindowApp window;

        if (!window.init(instance, controller, 1320, 820)) {
            MessageBoxW(nullptr, L"Não foi possível inicializar a janela DirectX 11 do Crivo.",
                        L"Crivo", MB_OK | MB_ICONERROR);
            if (SUCCEEDED(com)) CoUninitialize();
            return 1;
        }

        if (cmdLine && cmdLine[0] != L'\0') {
            int argc = 0;
            LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
            if (argv && argc >= 2 && argv[1][0] != L'\0') {
                const DWORD attrs = GetFileAttributesW(argv[1]);
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    controller.inspectInXRay(crivo::text::toUtf8(argv[1]), true);
                }
            }
            if (argv) LocalFree(argv);
        }

        exitCode = window.run();
        window.shutdown();
    }

    if (SUCCEEDED(com)) CoUninitialize();
    return exitCode;
}
