// Safe bounds-checked reader for ECMA-335 CLR metadata streams (#Strings and #US).
#include "engine/DotNetInspector.hpp"
#include "core/Text.hpp"
#include "engine/PeParser.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <unordered_set>

namespace crivo::engine {

namespace {

constexpr uint32_t kBsjbSignature = 0x424A5342; // "BSJB"
constexpr size_t kMaxUserStrings = 4096;
constexpr size_t kMaxUserStringSamples = 40;

template <typename T>
bool readAt(const uint8_t* data, size_t size, uint64_t off, T& out) noexcept {
    if (off > size || sizeof(T) > size - off) return false;
    std::memcpy(&out, data + off, sizeof(T));
    return true;
}

// ECMA-335 II.23.2 compressed unsigned integer used for #US blob lengths.
bool readCompressedUint(const uint8_t* buf, size_t size, size_t& pos, uint32_t& outLen) noexcept {
    if (pos >= size) return false;
    const uint8_t b0 = buf[pos];
    if ((b0 & 0x80) == 0) {
        outLen = b0;
        pos += 1;
        return true;
    }
    if ((b0 & 0xC0) == 0x80) {
        if (pos + 2 > size) return false;
        outLen = ((static_cast<uint32_t>(b0 & 0x3F)) << 8) | buf[pos + 1];
        pos += 2;
        return true;
    }
    if ((b0 & 0xE0) == 0xC0) {
        if (pos + 4 > size) return false;
        outLen = ((static_cast<uint32_t>(b0 & 0x1F)) << 24) |
                 (static_cast<uint32_t>(buf[pos + 1]) << 16) |
                 (static_cast<uint32_t>(buf[pos + 2]) << 8) |
                 buf[pos + 3];
        pos += 4;
        return true;
    }
    return false;
}

void scanStringsHeap(const uint8_t* heap, size_t heapSize, DotNetInfo& info) {
    struct Marker { std::string token; const char* label; };
    static const std::vector<Marker> kSensitiveRefs = {
        {"ProtectedData",            "ProtectedData (DPAPI)"},
        {"AesGcm",                   "AesGcm (decrypt Chromium)"},
        {"WebClient",                "System.Net.WebClient"},
        {"HttpClient",               "System.Net.Http.HttpClient"},
        {"SQLiteConnection",         "SQLiteConnection"},
        {"SqliteConnection",         "SqliteConnection"},
        {"ProcessStartInfo",         "ProcessStartInfo"},
        {"RegistryKey",              "Microsoft.Win32.RegistryKey"},
        {"SetValue",                 "Registry/Property SetValue"},
        {"CurrentUser",              "Registry.CurrentUser"},
        {text::joinParts({"FromBase", "64String"}), "Conversão Base64 .NET"},
        {"GetExecutingAssembly",     "Reflection Assembly"},
        {"VirtualAlloc",             "P/Invoke VirtualAlloc"},
        {"WriteProcessMemory",       "P/Invoke WriteProcessMemory"},
        {"CreateRemoteThread",       "P/Invoke CreateRemoteThread"},
        {"CryptUnprotectData",       "P/Invoke CryptUnprotectData"},
        {"SetWindowsHookEx",         "P/Invoke SetWindowsHookEx"},
        {"GetAsyncKeyState",         "P/Invoke GetAsyncKeyState"},
        {"Clipboard",                "Clipboard access"},
        {"ManagementObjectSearcher", "WMI query (System.Management)"}
    };

    struct ObfMarker { const char* token; const char* label; };
    static constexpr std::array<ObfMarker, 8> kObfuscators = {{
        {"Confuser",       "ConfuserEx"},
        {"Costura",        "Costura.Fody (embedder)"},
        {"SmartAssembly",  "SmartAssembly"},
        {"BabelObfuscator","Babel .NET"},
        {"Dotfuscator",    "Dotfuscator"},
        {"Eazfuscator",    "Eazfuscator.NET"},
        {"Reactor",        ".NET Reactor"},
        {"Obfuscar",       "Obfuscar"}
    }};

    std::unordered_set<std::string> seenRefs;
    size_t pos = 1; // offset 0 is always empty string
    while (pos < heapSize && info.metadataStringCount < 65536) {
        size_t end = pos;
        while (end < heapSize && heap[end] != 0) ++end;
        const size_t len = end - pos;
        if (len >= 4 && len <= 256) {
            ++info.metadataStringCount;
            const std::string_view token(reinterpret_cast<const char*>(heap + pos), len);
            for (const auto& m : kSensitiveRefs) {
                if (token == m.token || token.find(m.token) != std::string_view::npos) {
                    if (seenRefs.insert(m.label).second && info.suspiciousTypes.size() < 32) {
                        info.suspiciousTypes.push_back(m.label);
                    }
                }
            }
            if (!info.hasObfuscatorHint) {
                for (const auto& ob : kObfuscators) {
                    if (token.find(ob.token) != std::string_view::npos) {
                        info.hasObfuscatorHint = true;
                        info.obfuscatorName = ob.label;
                        break;
                    }
                }
            }
        }
        pos = end + 1;
    }
}

void scanUserStringsHeap(
    const uint8_t* heap,
    size_t heapSize,
    DotNetInfo& info,
    std::vector<std::string>& outDecoded) {
    size_t pos = 1;
    while (pos < heapSize && info.userStringCount < kMaxUserStrings) {
        uint32_t blobLen = 0;
        if (!readCompressedUint(heap, heapSize, pos, blobLen)) break;
        if (blobLen == 0) continue;
        if (blobLen > heapSize - pos) break;

        // #US blobs store UTF-16LE chars plus a trailing 1-byte terminal flag.
        const size_t utf16Bytes = (blobLen > 1) ? (blobLen - 1) : 0;
        const size_t charCount = std::min<size_t>(utf16Bytes / 2, 512);
        std::wstring wide;
        wide.reserve(charCount);
        for (size_t i = 0; i < charCount; ++i) {
            const uint16_t ch = static_cast<uint16_t>(heap[pos + i * 2]) |
                                (static_cast<uint16_t>(heap[pos + i * 2 + 1]) << 8);
            if (ch >= 0x20 && ch != 0x7F) {
                wide.push_back(static_cast<wchar_t>(ch));
            }
        }
        if (wide.size() >= 5) {
            ++info.userStringCount;
            std::string utf8 = text::toUtf8(wide);
            if (info.userStringSamples.size() < kMaxUserStringSamples) {
                info.userStringSamples.push_back(text::clipEnd(utf8, 140));
            }
            outDecoded.push_back(std::move(utf8));
        }
        pos += blobLen;
    }
}

} // namespace

DotNetInfo inspectDotNetMetadata(
    const uint8_t* data,
    size_t bufferSize,
    const PeInfo& pe,
    std::vector<std::string>& outDecodedUserStrings) {
    DotNetInfo info;
    if (!data || !pe.isPe || !pe.isDotNet || pe.clrDirectoryRva == 0) return info;

    uint64_t corOff = 0;
    if (!rvaToFileOffset(pe.clrDirectoryRva, pe, bufferSize, corOff)) return info;

    struct Cor20Prefix {
        uint32_t cb;
        uint16_t majorRuntime;
        uint16_t minorRuntime;
        uint32_t metaDataRva;
        uint32_t metaDataSize;
    };
    Cor20Prefix cor{};
    if (!readAt(data, bufferSize, corOff, cor) || cor.metaDataRva == 0) return info;

    uint64_t mdOff = 0;
    if (!rvaToFileOffset(cor.metaDataRva, pe, bufferSize, mdOff)) return info;

    uint32_t sig = 0;
    uint32_t versionLen = 0;
    if (!readAt(data, bufferSize, mdOff, sig) || sig != kBsjbSignature) return info;
    if (!readAt(data, bufferSize, mdOff + 12, versionLen) || versionLen > 256) return info;
    if (mdOff + 16 + versionLen + 4 > bufferSize) return info;

    const char* verPtr = reinterpret_cast<const char*>(data + mdOff + 16);
    size_t actualVerLen = 0;
    while (actualVerLen < versionLen && verPtr[actualVerLen] != '\0') ++actualVerLen;
    info.runtimeVersion.assign(verPtr, actualVerLen);

    const uint64_t paddedVer = (static_cast<uint64_t>(versionLen) + 3ull) & ~3ull;
    uint64_t cursor = mdOff + 16 + paddedVer;
    uint16_t flags = 0;
    uint16_t streamCount = 0;
    if (!readAt(data, bufferSize, cursor, flags) || !readAt(data, bufferSize, cursor + 2, streamCount)) {
        return info;
    }
    cursor += 4;
    streamCount = std::min<uint16_t>(streamCount, 32);

    for (uint16_t i = 0; i < streamCount; ++i) {
        uint32_t relOff = 0;
        uint32_t stSize = 0;
        if (!readAt(data, bufferSize, cursor, relOff) || !readAt(data, bufferSize, cursor + 4, stSize)) break;
        cursor += 8;

        std::string name;
        while (cursor < bufferSize && name.size() < 32) {
            const uint8_t ch = data[cursor++];
            if (ch == 0) break;
            if (ch >= 0x20 && ch <= 0x7E) name.push_back(static_cast<char>(ch));
        }
        // Stream names are null-terminated and padded to a 4-byte boundary.
        const uint64_t rel = cursor - mdOff;
        cursor = mdOff + ((rel + 3ull) & ~3ull);

        if (name.empty()) continue;
        info.streamNames.push_back(name);

        const uint64_t absOff = mdOff + relOff;
        if (absOff >= bufferSize || stSize == 0) continue;
        const size_t safeSize = std::min<size_t>(stSize, bufferSize - static_cast<size_t>(absOff));

        if (name == "#Strings") {
            scanStringsHeap(data + absOff, safeSize, info);
        } else if (name == "#US") {
            scanUserStringsHeap(data + absOff, safeSize, info, outDecodedUserStrings);
        } else if (name == "#-" || name == "#! ") {
            info.hasObfuscatorHint = true;
            if (info.obfuscatorName.empty()) info.obfuscatorName = "Stream CLR não-padrão (" + name + ")";
        }
    }

    info.parsed = true;
    return info;
}

} // namespace crivo::engine
