// Parses Mark-of-the-Web metadata written by browsers and chat clients on NTFS volumes.
#include "core/ZoneInfo.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <windows.h>

#include <array>
#include <cstdlib>
#include <sstream>

namespace crivo::zone {

namespace {

const char* zoneIdToLabel(int id) noexcept {
    switch (id) {
        case 0: return "Computador local";
        case 1: return "Intranet local";
        case 2: return "Sites confiáveis";
        case 3: return "Internet";
        case 4: return "Sites restritos";
        default: return "Desconhecida";
    }
}

void classifyOriginUrl(ZoneInfo& info) {
    const std::string combined = text::toLowerAscii(info.hostUrl + " " + info.referrerUrl);
    if (combined.empty()) {
        if (info.fromInternet) info.sourceTag = "Download externo";
        return;
    }

    struct HostTag {
        const char* needle;
        const char* label;
        bool untrusted;
    };
    static constexpr std::array<HostTag, 14> kTags = {{
        {"cdn.discordapp.com",   "Discord CDN",     true},
        {"media.discordapp.net", "Discord Media",   true},
        {"t.me",                 "Telegram",        true},
        {"telegram",             "Telegram",        true},
        {"mediafire.com",        "MediaFire",       true},
        {"mega.nz",              "MEGA",            true},
        {"gofile.io",            "Gofile",          true},
        {"pixeldrain.com",       "Pixeldrain",      true},
        {"anonfiles",            "AnonFiles",       true},
        {"pastebin.com",         "Pastebin",        true},
        {"github.com",           "GitHub",          false},
        {"githubusercontent.com","GitHub Raw",      true},
        {"microsoft.com",        "Microsoft",       false},
        {"steampowered.com",     "Steam",           false}
    }};

    for (const auto& entry : kTags) {
        if (combined.find(entry.needle) != std::string::npos) {
            info.sourceTag = entry.label;
            info.fromUntrustedHost = entry.untrusted;
            return;
        }
    }

    if (info.hostUrl == "about:internet") {
        info.sourceTag = "Navegador / cliente local";
    } else if (info.fromInternet) {
        info.sourceTag = "Navegador";
    }
}

} // namespace

ZoneInfo readZoneIdentifier(const std::string& filePathUtf8) {
    ZoneInfo info;
    if (filePathUtf8.empty()) return info;

    const std::wstring adsPath = winpath::toExtended(filePathUtf8) + L":Zone.Identifier";
    HANDLE file = CreateFileW(
        adsPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return info;
    }

    char raw[8192]{};
    DWORD got = 0;
    const BOOL ok = ReadFile(file, raw, sizeof(raw) - 1, &got, nullptr);
    CloseHandle(file);
    if (!ok || got == 0) {
        return info;
    }

    info.present = true;
    std::string content(raw, got);
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        const std::string trimmed = text::trim(line);
        const size_t eq = trimmed.find('=');
        if (eq == std::string::npos) continue;

        const std::string key = text::toLowerAscii(text::trim(trimmed.substr(0, eq)));
        const std::string val = text::trim(trimmed.substr(eq + 1));
        if (key == "zoneid") {
            info.zoneId = std::atoi(val.c_str());
        } else if (key == "referrerurl") {
            info.referrerUrl = val;
        } else if (key == "hosturl") {
            info.hostUrl = val;
        }
    }

    if (info.zoneId >= 0) {
        info.zoneLabel = zoneIdToLabel(info.zoneId);
        info.fromInternet = (info.zoneId >= 3);
    }
    classifyOriginUrl(info);
    return info;
}

} // namespace crivo::zone
