// Windows path handling, KnownFolders, extended paths, error formatting and extension checks.
#pragma once

#include <windows.h>
#include <shlobj.h>

#include <cstdint>
#include <string>
#include <string_view>

namespace crivo::winpath {

std::string normalizeLower(std::string_view path);
std::wstring toExtended(std::string_view pathUtf8);
std::wstring toExtendedWide(std::wstring_view path);

std::string fileName(std::string_view path);
std::string extensionLower(std::string_view path);
std::string parentDir(std::string_view path);
bool isInsideFolder(std::string_view filePath, std::string_view folderPath);
bool hasDoubleExecutableExtension(std::string_view name);

bool fileExists(std::string_view pathUtf8);
bool dirExists(std::string_view pathUtf8);
bool isHighRiskUserFolder(std::string_view pathUtf8);
bool isProcessElevated();

std::string expandEnv(std::string_view input);
std::string knownFolder(REFKNOWNFOLDERID id);
std::string appDataDir();    // %LOCALAPPDATA%\Crivo
std::string executablePath();
std::string formatWinError(uint32_t errorCode);

bool revealInExplorer(std::string_view pathUtf8);
bool openUrl(std::string_view urlUtf8);

bool isPeExtension(std::string_view extLower);
bool isScriptExtension(std::string_view extLower);
bool isArchiveExtension(std::string_view extLower);
bool isPriorityScanExtension(std::string_view extLower);

} // namespace crivo::winpath
