cmake_minimum_required(VERSION 3.24)
project(Crivo VERSION 2.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "Crivo requer Windows (Win32, CNG, WinVerifyTrust, WinHTTP, DirectX 11).")
endif()

include(FetchContent)
set(FETCHCONTENT_UPDATES_DISCONNECTED ON)

FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.91.8
    GIT_SHALLOW    TRUE
)

FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

FetchContent_Declare(
    sqlite3_src
    URL https://www.sqlite.org/2025/sqlite-amalgamation-3490100.zip
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

FetchContent_Declare(
    miniz_src
    URL https://github.com/richgel999/miniz/releases/download/3.0.2/miniz-3.0.2.zip
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

FetchContent_MakeAvailable(imgui nlohmann_json sqlite3_src miniz_src)

add_library(sqlite3 STATIC "${sqlite3_src_SOURCE_DIR}/sqlite3.c")
target_include_directories(sqlite3 PUBLIC "${sqlite3_src_SOURCE_DIR}")
target_compile_definitions(sqlite3 PRIVATE
    SQLITE_THREADSAFE=1
    SQLITE_ENABLE_FTS5=0
    SQLITE_OMIT_LOAD_EXTENSION=1
    SQLITE_DEFAULT_MEMSTATUS=0
    SQLITE_DQS=0
)

add_library(miniz STATIC "${miniz_src_SOURCE_DIR}/miniz.c")
target_include_directories(miniz PUBLIC "${miniz_src_SOURCE_DIR}")
target_compile_definitions(miniz PRIVATE MINIZ_NO_STDIO)

add_library(imgui_dx11 STATIC
    "${imgui_SOURCE_DIR}/imgui.cpp"
    "${imgui_SOURCE_DIR}/imgui_draw.cpp"
    "${imgui_SOURCE_DIR}/imgui_tables.cpp"
    "${imgui_SOURCE_DIR}/imgui_widgets.cpp"
    "${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp"
    "${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp"
)
target_include_directories(imgui_dx11 PUBLIC
    "${imgui_SOURCE_DIR}"
    "${imgui_SOURCE_DIR}/backends"
)
target_compile_definitions(imgui_dx11 PUBLIC
    IMGUI_DISABLE_OBSOLETE_FUNCTIONS
    IMGUI_USE_WCHAR32
)

if(MSVC)
    target_compile_options(sqlite3 PRIVATE /W0 /O2)
    target_compile_options(miniz PRIVATE /W0 /O2)
    target_compile_options(imgui_dx11 PRIVATE /W0)
endif()

set(CRIVO_CORE_SOURCES
    src/core/Types.hpp
    src/core/Text.hpp
    src/core/Text.cpp
    src/core/WinPath.hpp
    src/core/WinPath.cpp
    src/core/Crypto.hpp
    src/core/Crypto.cpp
    src/core/ZoneInfo.hpp
    src/core/ZoneInfo.cpp
    src/core/TrustVerifier.hpp
    src/core/TrustVerifier.cpp
    src/core/ConfigStore.hpp
    src/core/ConfigStore.cpp
    src/core/ReportExporter.hpp
    src/core/ReportExporter.cpp

    src/engine/PeParser.hpp
    src/engine/PeParser.cpp
    src/engine/DotNetInspector.hpp
    src/engine/DotNetInspector.cpp
    src/engine/StringExtractor.hpp
    src/engine/StringExtractor.cpp
    src/engine/RuleSet.hpp
    src/engine/RuleSet.cpp
    src/engine/ArchiveScanner.hpp
    src/engine/ArchiveScanner.cpp
    src/engine/RiskScorer.hpp
    src/engine/RiskScorer.cpp
    src/engine/FileAnalyzer.hpp
    src/engine/FileAnalyzer.cpp

    src/scanner/ScanCache.hpp
    src/scanner/ScanCache.cpp
    src/scanner/ThreadPool.hpp
    src/scanner/ThreadPool.cpp
    src/scanner/FileScanner.hpp
    src/scanner/FileScanner.cpp
    src/scanner/PersistenceScanner.hpp
    src/scanner/PersistenceScanner.cpp

    src/quarantine/QuarantineManager.hpp
    src/quarantine/QuarantineManager.cpp

    src/monitor/ProcessMonitor.hpp
    src/monitor/ProcessMonitor.cpp
    src/monitor/FolderWatchdog.hpp
    src/monitor/FolderWatchdog.cpp

    src/net/HashLookup.hpp
    src/net/HashLookup.cpp
)

add_library(crivo_core STATIC ${CRIVO_CORE_SOURCES})
target_include_directories(crivo_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources"
)
target_link_libraries(crivo_core PUBLIC
    sqlite3
    miniz
    nlohmann_json::nlohmann_json
    advapi32
    bcrypt
    wintrust
    crypt32
    ole32
    oleaut32
    shell32
    shlwapi
    taskschd
    wbemuuid
    iphlpapi
    ws2_32
    psapi
    winhttp
    ntdll
    uuid
)
target_compile_definitions(crivo_core PUBLIC
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _WIN32_WINNT=0x0A00
)

set(CRIVO_UI_SOURCES
    src/main.cpp
    src/ui/TextureLoader.hpp
    src/ui/TextureLoader.cpp
    src/ui/ShellIntegration.hpp
    src/ui/ShellIntegration.cpp
    src/ui/Theme.hpp
    src/ui/Theme.cpp
    src/ui/WindowApp.hpp
    src/ui/WindowApp.cpp
    src/ui/AppController.hpp
    src/ui/AppController.cpp
    src/ui/Views.hpp
    src/ui/ShellView.cpp
    src/ui/OverviewView.cpp
    src/ui/ScannerView.cpp
    src/ui/XRayView.cpp
    src/ui/ProcessesView.cpp
    src/ui/PersistenceView.cpp
    src/ui/QuarantineView.cpp
    src/ui/SettingsView.cpp
    resources/crivo.rc
)

add_executable(Crivo WIN32 ${CRIVO_UI_SOURCES})
target_link_libraries(Crivo PRIVATE
    crivo_core
    imgui_dx11
    d3d11
    dxgi
    dwmapi
    windowscodecs
    user32
    gdi32
    comdlg32
)

option(CRIVO_BUILD_TESTS "Compilar suite de testes do motor" ON)
if(CRIVO_BUILD_TESTS)
    add_executable(crivo_tests tests/engine_tests.cpp)
    target_link_libraries(crivo_tests PRIVATE crivo_core)
endif()

if(MSVC)
    foreach(target crivo_core Crivo)
        target_compile_options(${target} PRIVATE
            /utf-8
            /W4
            /WX-
            /permissive-
            /MP
            /Zc:__cplusplus
            /wd4100
        )
    endforeach()
    set_property(TARGET Crivo PROPERTY VS_DPI_AWARE "PerMonitor")
    target_link_options(Crivo PRIVATE /MANIFEST:NO)
    if(TARGET crivo_tests)
        target_compile_options(crivo_tests PRIVATE /utf-8 /W4 /permissive- /Zc:__cplusplus)
    endif()
endif()
