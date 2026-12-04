// Single source of truth for Win32 path operations and shell helpers.
#include "core/WinPath.hpp"
#include "core/Text.hpp"

#include <shellapi.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>

namespace crivo::winpath {

std::string normalizeLower(std::string_view path) {
    std::string out = text::toLowerAscii(text::trim(path));
    std::replace(out.begin(), out.end(), '/', '\\');

    std::string collapsed;
    collapsed.reserve(out.size());
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '\\' && i > 1 && !collapsed.empty() && collapsed.back() == '\\') {
            continue;
        }
        collapsed.push_back(out[i]);
    }
    while (collapsed.size() > 3 && collapsed.back() == '\\') {
        collapsed.pop_back();
    }
    return collapsed;
}

std::wstring toExtendedWide(std::wstring_view path) {
    std::wstring out(path);
    if (out.size() >= 240 && out.rfind(L"\\\\?\\", 0) != 0) {
        if (out.rfind(L"\\\\", 0) == 0) {
            out = L"\\\\?\\UNC\\" + out.substr(2);
        } else {
            out = L"\\\\?\\" + out;
        }
    }
    return out;
}

std::wstring toExtended(std::string_view pathUtf8) {
    return toExtendedWide(text::toWide(pathUtf8));
}

std::string fileName(std::string_view path) {
    const size_t pos = path.find_last_of("\\/");
    return (pos == std::string_view::npos) ? std::string(path) : std::string(path.substr(pos + 1));
}

std::string extensionLower(std::string_view path) {
    const std::string name = fileName(path);
    const size_t dot = name.find_last_of('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 >= name.size()) return {};
    return text::toLowerAscii(std::string_view(name).substr(dot));
}

std::string parentDir(std::string_view path) {
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string_view::npos) return {};
    if (pos == 2 && path.size() >= 3 && path[1] == ':') return std::string(path.substr(0, 3));
    return std::string(path.substr(0, pos));
}

bool isInsideFolder(std::string_view filePath, std::string_view folderPath) {
    const std::string file = normalizeLower(filePath);
    const std::string folder = normalizeLower(folderPath);
    if (folder.empty() || file.size() < folder.size()) return false;
    if (file.compare(0, folder.size(), folder) != 0) return false;
    if (file.size() == folder.size()) return true;
    return folder.back() == '\\' || file[folder.size()] == '\\';
}

bool hasDoubleExecutableExtension(std::string_view name) {
    const std::string lower = text::toLowerAscii(fileName(name));
    const size_t lastDot = lower.find_last_of('.');
    if (lastDot == std::string::npos || lastDot < 3) return false;

    const std::string_view outer = std::string_view(lower).substr(lastDot);
    const bool outerExec = isPeExtension(outer) || isScriptExtension(outer) ||
                           outer == ".lnk" || outer == ".pif" || outer == ".iso";
    if (!outerExec) return false;

    const std::string_view stem = std::string_view(lower).substr(0, lastDot);
    const size_t prevDot = stem.find_last_of('.');
    if (prevDot == std::string::npos) return false;

    const std::string_view inner = stem.substr(prevDot);
    static constexpr std::array<std::string_view, 14> kDecoyExts = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".txt", ".png", ".jpg", ".jpeg", ".mp4", ".mp3", ".rtf"
    };
    return std::find(kDecoyExts.begin(), kDecoyExts.end(), inner) != kDecoyExts.end();
}

bool fileExists(std::string_view pathUtf8) {
    if (pathUtf8.empty()) return false;
    const DWORD attrs = GetFileAttributesW(toExtended(pathUtf8).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool dirExists(std::string_view pathUtf8) {
    if (pathUtf8.empty()) return false;
    const DWORD attrs = GetFileAttributesW(toExtended(pathUtf8).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool isHighRiskUserFolder(std::string_view pathUtf8) {
    const std::string lower = normalizeLower(pathUtf8);
    if (lower.empty()) return false;
    static constexpr std::array<const char*, 6> kFolders = {
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\appdata\\roaming\\",
        "\\programdata\\"
    };
    for (const char* folder : kFolders) {
        if (lower.find(folder) != std::string::npos) return true;
    }
    return false;
}

bool isProcessElevated() {
    static const bool elevated = [] {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        TOKEN_ELEVATION info{};
        DWORD size = 0;
        const bool ok = GetTokenInformation(token, TokenElevation, &info, sizeof(info), &size) != 0;
        CloseHandle(token);
        return ok && info.TokenIsElevated != 0;
    }();
    return elevated;
}

std::string expandEnv(std::string_view input) {
    if (input.empty()) return {};
    const std::wstring wide = text::toWide(input);
    const DWORD needed = ExpandEnvironmentStringsW(wide.c_str(), nullptr, 0);
    if (needed == 0) return std::string(input);
    std::wstring out(needed, L'\0');
    const DWORD written = ExpandEnvironmentStringsW(wide.c_str(), out.data(), needed);
    if (written == 0) return std::string(input);
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return text::toUtf8(out);
}

std::string knownFolder(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &raw)) || !raw) return {};
    std::string result = text::toUtf8(raw);
    CoTaskMemFree(raw);
    return result;
}

std::string appDataDir() {
    const std::string local = knownFolder(FOLDERID_LocalAppData);
    const std::filesystem::path base = local.empty()
        ? (std::filesystem::current_path() / L"crivo_data")
        : (std::filesystem::path(text::toWide(local)) / L"Crivo");
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    return text::toUtf8(base.wstring());
}

std::string executablePath() {
    std::wstring buf(MAX_PATH * 2, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    return text::toUtf8(buf);
}

std::string formatWinError(uint32_t errorCode) {
    char buf[96]{};
    std::snprintf(buf, sizeof(buf), "Win32 0x%08lX (%lu)",
                  static_cast<unsigned long>(errorCode),
                  static_cast<unsigned long>(errorCode));
    return buf;
}

bool revealInExplorer(std::string_view pathUtf8) {
    if (pathUtf8.empty()) return false;
    const std::wstring arg = L"/select,\"" + text::toWide(pathUtf8) + L"\"";
    return reinterpret_cast<intptr_t>(ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL)) > 32;
}

bool openUrl(std::string_view urlUtf8) {
    if (urlUtf8.empty()) return false;
    const std::wstring url = text::toWide(urlUtf8);
    return reinterpret_cast<intptr_t>(ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) > 32;
}

bool isPeExtension(std::string_view extLower) {
    return extLower == ".exe" || extLower == ".dll" || extLower == ".sys" ||
           extLower == ".scr" || extLower == ".ocx" || extLower == ".cpl" ||
           extLower == ".drv" || extLower == ".efi" || extLower == ".com" ||
           extLower == ".ax"  || extLower == ".mui";
}

bool isScriptExtension(std::string_view extLower) {
    return extLower == ".ps1" || extLower == ".psm1" || extLower == ".bat" ||
           extLower == ".cmd" || extLower == ".vbs"  || extLower == ".vbe" ||
           extLower == ".js"  || extLower == ".jse"  || extLower == ".wsf" ||
           extLower == ".wsh" || extLower == ".hta"  || extLower == ".py"  ||
           extLower == ".pyw" || extLower == ".reg";
}

bool isArchiveExtension(std::string_view extLower) {
    return extLower == ".zip" || extLower == ".msi";
}

bool isPriorityScanExtension(std::string_view extLower) {
    return isPeExtension(extLower) || isScriptExtension(extLower) ||
           isArchiveExtension(extLower) || extLower == ".lnk" ||
           extLower == ".jar" || extLower == ".pif" ||
           extLower == ".bin" || extLower == ".tmp";
}

} // namespace crivo::winpath
