// Reads PE images strictly from raw byte buffers; never maps or executes target files.
#include "engine/PeParser.hpp"
#include "core/Crypto.hpp"
#include "core/Text.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace crivo::engine {

namespace {

constexpr uint32_t kMaxSections = 96;
constexpr uint32_t kMaxImportDlls = 256;
constexpr uint32_t kMaxImportsTotal = 8192;

template <typename T>
bool readAt(const uint8_t* data, size_t size, uint64_t offset, T& out) noexcept {
    if (offset > size || sizeof(T) > size - offset) return false;
    std::memcpy(&out, data + offset, sizeof(T));
    return true;
}

std::string readAsciiZ(const uint8_t* data, size_t size, uint64_t offset, size_t maxLen) {
    if (offset >= size) return {};
    const size_t limit = std::min<size_t>(size - static_cast<size_t>(offset), maxLen);
    std::string out;
    out.reserve(std::min<size_t>(limit, 64));
    for (size_t i = 0; i < limit; ++i) {
        const uint8_t b = data[offset + i];
        if (b < 0x20 || b > 0x7E) break;
        out.push_back(static_cast<char>(b));
    }
    return out;
}

std::string cleanSectionName(const BYTE raw[IMAGE_SIZEOF_SHORT_NAME]) {
    std::string out;
    out.reserve(IMAGE_SIZEOF_SHORT_NAME);
    for (int i = 0; i < IMAGE_SIZEOF_SHORT_NAME && raw[i] != 0; ++i) {
        out.push_back((raw[i] >= 0x20 && raw[i] <= 0x7E) ? static_cast<char>(raw[i]) : '?');
    }
    return out.empty() ? "<sem nome>" : out;
}

std::string matchPackerName(const std::string& secName) {
    const std::string lower = text::toLowerAscii(secName);
    struct Sig { const char* token; const char* label; };
    static constexpr std::array<Sig, 19> kPackers = {{
        {"upx0", "UPX"}, {"upx1", "UPX"}, {"upx2", "UPX"}, {".upx", "UPX"},
        {".vmp", "VMProtect"}, {"vmp0", "VMProtect"}, {"vmp1", "VMProtect"}, {"vmp2", "VMProtect"},
        {".themida", "Themida / WinLicense"}, {"themida", "Themida / WinLicense"}, {".winlice", "WinLicense"},
        {".enigma", "Enigma Protector"}, {"enigma", "Enigma Protector"},
        {".aspack", "ASPack"}, {".mpress", "MPRESS"}, {".petite", "Petite"},
        {".nsp", "NsPack"}, {".packed", "Packer genérico"}, {".rlpack", "RLPack"}
    }};
    for (const auto& sig : kPackers) {
        if (lower.find(sig.token) != std::string::npos) return sig.label;
    }
    return {};
}

std::string machineLabel(uint16_t machine) {
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386:  return "x86 (32-bit)";
        case IMAGE_FILE_MACHINE_AMD64: return "x64 (AMD64)";
        case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
        case IMAGE_FILE_MACHINE_ARMNT: return "ARM";
        default: {
            char buf[24]{};
            std::snprintf(buf, sizeof(buf), "0x%04X", machine);
            return buf;
        }
    }
}

std::string subsystemLabel(uint16_t sub) {
    switch (sub) {
        case IMAGE_SUBSYSTEM_NATIVE:                   return "Native / Driver";
        case IMAGE_SUBSYSTEM_WINDOWS_GUI:              return "Windows GUI";
        case IMAGE_SUBSYSTEM_WINDOWS_CUI:              return "Console (CUI)";
        case IMAGE_SUBSYSTEM_EFI_APPLICATION:          return "EFI App";
        case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:  return "EFI Boot Driver";
        case IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:       return "EFI Runtime Driver";
        case IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION: return "Boot App";
        default: {
            char buf[32]{};
            std::snprintf(buf, sizeof(buf), "Subsistema %u", sub);
            return buf;
        }
    }
}

void parseThunks(
    const uint8_t* data,
    size_t bufferSize,
    uint32_t thunkRva,
    const std::string& dllName,
    PeInfo& pe,
    bool entriesAreVa) {
    uint64_t thunkOff = 0;
    if (!rvaToFileOffset(thunkRva, pe, bufferSize, thunkOff)) return;

    const size_t stride = pe.is64Bit ? sizeof(uint64_t) : sizeof(uint32_t);
    const uint64_t ordMask = pe.is64Bit ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;

    for (uint32_t i = 0; i < 2048 && pe.imports.size() < kMaxImportsTotal; ++i) {
        const uint64_t pos = thunkOff + static_cast<uint64_t>(i) * stride;
        uint64_t raw = 0;
        if (pe.is64Bit) {
            if (!readAt(data, bufferSize, pos, raw)) break;
        } else {
            uint32_t raw32 = 0;
            if (!readAt(data, bufferSize, pos, raw32)) break;
            raw = raw32;
        }
        if (raw == 0) break;

        PeImportEntry entry;
        entry.dllName = dllName;
        if ((raw & ordMask) != 0) {
            entry.byOrdinal = true;
            entry.ordinal = static_cast<uint16_t>(raw & 0xFFFFu);
            entry.functionName = "Ordinal#" + std::to_string(entry.ordinal);
        } else {
            uint64_t nameRva = raw;
            if (entriesAreVa && nameRva >= pe.imageBase) nameRva -= pe.imageBase;
            if (nameRva > 0xFFFFFFFFull) break;
            uint64_t hintOff = 0;
            if (!rvaToFileOffset(static_cast<uint32_t>(nameRva), pe, bufferSize, hintOff)) break;
            entry.functionName = readAsciiZ(data, bufferSize, hintOff + 2, 160);
            if (entry.functionName.empty()) continue;
            entry.category = classifyApiImport(entry.functionName);
        }
        pe.imports.push_back(std::move(entry));
    }
}

void parseImportDirectories(
    const uint8_t* data,
    size_t bufferSize,
    const std::array<IMAGE_DATA_DIRECTORY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES>& dirs,
    uint32_t dirCount,
    PeInfo& pe) {
    std::unordered_set<std::string> seenDlls;

    if (dirCount > IMAGE_DIRECTORY_ENTRY_IMPORT && dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        uint64_t off = 0;
        if (rvaToFileOffset(dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress, pe, bufferSize, off)) {
            for (uint32_t i = 0; i < kMaxImportDlls && pe.imports.size() < kMaxImportsTotal; ++i) {
                IMAGE_IMPORT_DESCRIPTOR desc{};
                if (!readAt(data, bufferSize, off + static_cast<uint64_t>(i) * sizeof(desc), desc)) break;
                if (desc.Name == 0 && desc.FirstThunk == 0 && desc.OriginalFirstThunk == 0) break;

                uint64_t nameOff = 0;
                if (!rvaToFileOffset(desc.Name, pe, bufferSize, nameOff)) continue;
                const std::string dll = readAsciiZ(data, bufferSize, nameOff, 128);
                if (dll.empty()) continue;
                seenDlls.insert(text::toLowerAscii(dll));

                const uint32_t thunk = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
                if (thunk) parseThunks(data, bufferSize, thunk, dll, pe, false);
            }
        }
    }

    if (dirCount > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT && dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0) {
        struct DelayDesc {
            uint32_t attributes, dllNameRva, moduleHandleRva, iatRva;
            uint32_t intRva, boundIatRva, unloadIatRva, timeDateStamp;
        };
        uint64_t off = 0;
        if (rvaToFileOffset(dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress, pe, bufferSize, off)) {
            for (uint32_t i = 0; i < 64 && pe.imports.size() < kMaxImportsTotal; ++i) {
                DelayDesc desc{};
                if (!readAt(data, bufferSize, off + static_cast<uint64_t>(i) * sizeof(desc), desc)) break;
                if (desc.dllNameRva == 0 && desc.intRva == 0) break;

                const bool usesRva = (desc.attributes & 1u) != 0;
                uint32_t nameRva = desc.dllNameRva;
                uint32_t intRva = desc.intRva;
                if (!usesRva && !pe.is64Bit && nameRva >= pe.imageBase && intRva >= pe.imageBase) {
                    nameRva = static_cast<uint32_t>(nameRva - pe.imageBase);
                    intRva = static_cast<uint32_t>(intRva - pe.imageBase);
                }
                uint64_t nameOff = 0;
                if (!rvaToFileOffset(nameRva, pe, bufferSize, nameOff)) continue;
                const std::string dll = readAsciiZ(data, bufferSize, nameOff, 128);
                if (dll.empty()) continue;
                seenDlls.insert(text::toLowerAscii(dll));
                if (intRva) parseThunks(data, bufferSize, intRva, dll + " (delay)", pe, !usesRva);
            }
        }
    }

    pe.importedDllCount = static_cast<uint32_t>(seenDlls.size());
}

void detectTlsCallbacks(const uint8_t* data, size_t bufferSize, uint32_t tlsRva, PeInfo& pe) {
    uint64_t tlsOff = 0;
    if (!rvaToFileOffset(tlsRva, pe, bufferSize, tlsOff)) return;

    uint64_t cbArrayVa = 0;
    if (pe.is64Bit) {
        IMAGE_TLS_DIRECTORY64 tls{};
        if (!readAt(data, bufferSize, tlsOff, tls)) return;
        cbArrayVa = tls.AddressOfCallBacks;
    } else {
        IMAGE_TLS_DIRECTORY32 tls{};
        if (!readAt(data, bufferSize, tlsOff, tls)) return;
        cbArrayVa = tls.AddressOfCallBacks;
    }
    if (cbArrayVa <= pe.imageBase || (cbArrayVa - pe.imageBase) > 0xFFFFFFFFull) return;

    uint64_t cbOff = 0;
    if (!rvaToFileOffset(static_cast<uint32_t>(cbArrayVa - pe.imageBase), pe, bufferSize, cbOff)) return;
    if (pe.is64Bit) {
        uint64_t first = 0;
        pe.hasTlsCallbacks = readAt(data, bufferSize, cbOff, first) && first != 0;
    } else {
        uint32_t first = 0;
        pe.hasTlsCallbacks = readAt(data, bufferSize, cbOff, first) && first != 0;
    }
}

} // namespace

bool hasPeMagic(const uint8_t* data, size_t size) noexcept {
    IMAGE_DOS_HEADER dos{};
    if (!readAt(data, size, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return false;
    uint32_t sig = 0;
    return readAt(data, size, static_cast<uint64_t>(dos.e_lfanew), sig) && sig == IMAGE_NT_SIGNATURE;
}

bool rvaToFileOffset(uint32_t rva, const PeInfo& pe, size_t bufferSize, uint64_t& outOffset) noexcept {
    if (rva < pe.sizeOfHeaders && rva < bufferSize) {
        outOffset = rva;
        return true;
    }
    for (const auto& sec : pe.sections) {
        const uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
        if (rva >= sec.virtualAddress && rva < static_cast<uint64_t>(sec.virtualAddress) + span) {
            const uint64_t delta = rva - sec.virtualAddress;
            if (delta >= sec.rawSize) return false;
            const uint64_t fileOff = static_cast<uint64_t>(sec.rawAddress) + delta;
            if (fileOff >= bufferSize) return false;
            outOffset = fileOff;
            return true;
        }
    }
    return false;
}

ApiCategory classifyApiImport(std::string_view fn) {
    static const std::unordered_map<std::string_view, ApiCategory> kMap = {
        {"OpenProcess", ApiCategory::ProcessInjection},
        {"NtOpenProcess", ApiCategory::ProcessInjection},
        {"ZwOpenProcess", ApiCategory::ProcessInjection},
        {"VirtualAllocEx", ApiCategory::ProcessInjection},
        {"NtAllocateVirtualMemory", ApiCategory::ProcessInjection},
        {"ZwAllocateVirtualMemory", ApiCategory::ProcessInjection},
        {"WriteProcessMemory", ApiCategory::ProcessInjection},
        {"NtWriteVirtualMemory", ApiCategory::ProcessInjection},
        {"ZwWriteVirtualMemory", ApiCategory::ProcessInjection},
        {"ReadProcessMemory", ApiCategory::ProcessInjection},
        {"CreateRemoteThread", ApiCategory::ProcessInjection},
        {"CreateRemoteThreadEx", ApiCategory::ProcessInjection},
        {"NtCreateThreadEx", ApiCategory::ProcessInjection},
        {"RtlCreateUserThread", ApiCategory::ProcessInjection},
        {"QueueUserAPC", ApiCategory::ProcessInjection},
        {"NtQueueApcThread", ApiCategory::ProcessInjection},
        {"SetThreadContext", ApiCategory::ProcessInjection},
        {"NtSetContextThread", ApiCategory::ProcessInjection},
        {"GetThreadContext", ApiCategory::ProcessInjection},
        {"SuspendThread", ApiCategory::ProcessInjection},
        {"ResumeThread", ApiCategory::ProcessInjection},
        {"NtUnmapViewOfSection", ApiCategory::ProcessInjection},
        {"ZwUnmapViewOfSection", ApiCategory::ProcessInjection},
        {"NtMapViewOfSection", ApiCategory::ProcessInjection},
        {"VirtualProtectEx", ApiCategory::ProcessInjection},

        {"LoadLibraryA", ApiCategory::DynamicResolution},
        {"LoadLibraryW", ApiCategory::DynamicResolution},
        {"LoadLibraryExA", ApiCategory::DynamicResolution},
        {"LoadLibraryExW", ApiCategory::DynamicResolution},
        {"GetProcAddress", ApiCategory::DynamicResolution},
        {"LdrGetProcedureAddress", ApiCategory::DynamicResolution},
        {"LdrLoadDll", ApiCategory::DynamicResolution},
        {"VirtualProtect", ApiCategory::DynamicResolution},
        {"NtProtectVirtualMemory", ApiCategory::DynamicResolution},
        {"VirtualAlloc", ApiCategory::DynamicResolution},

        {"CryptUnprotectData", ApiCategory::CredentialAccess},
        {"CryptUnprotectMemory", ApiCategory::CredentialAccess},
        {"CredEnumerateA", ApiCategory::CredentialAccess},
        {"CredEnumerateW", ApiCategory::CredentialAccess},
        {"CredReadA", ApiCategory::CredentialAccess},
        {"CredReadW", ApiCategory::CredentialAccess},
        {"LsaRetrievePrivateData", ApiCategory::CredentialAccess},
        {"MiniDumpWriteDump", ApiCategory::CredentialAccess},
        {"VaultEnumerateItems", ApiCategory::CredentialAccess},
        {"VaultGetItem", ApiCategory::CredentialAccess},
        {"SamIConnect", ApiCategory::CredentialAccess},

        {"SetWindowsHookExA", ApiCategory::Surveillance},
        {"SetWindowsHookExW", ApiCategory::Surveillance},
        {"GetAsyncKeyState", ApiCategory::Surveillance},
        {"GetKeyState", ApiCategory::Surveillance},
        {"GetKeyboardState", ApiCategory::Surveillance},
        {"GetClipboardData", ApiCategory::Surveillance},
        {"GetForegroundWindow", ApiCategory::Surveillance},
        {"BitBlt", ApiCategory::Surveillance},
        {"capCreateCaptureWindowA", ApiCategory::Surveillance},
        {"capCreateCaptureWindowW", ApiCategory::Surveillance},

        {"InternetOpenA", ApiCategory::NetworkExfil},
        {"InternetOpenW", ApiCategory::NetworkExfil},
        {"InternetOpenUrlA", ApiCategory::NetworkExfil},
        {"InternetOpenUrlW", ApiCategory::NetworkExfil},
        {"InternetConnectA", ApiCategory::NetworkExfil},
        {"InternetConnectW", ApiCategory::NetworkExfil},
        {"HttpOpenRequestA", ApiCategory::NetworkExfil},
        {"HttpOpenRequestW", ApiCategory::NetworkExfil},
        {"HttpSendRequestA", ApiCategory::NetworkExfil},
        {"HttpSendRequestW", ApiCategory::NetworkExfil},
        {"WinHttpOpen", ApiCategory::NetworkExfil},
        {"WinHttpConnect", ApiCategory::NetworkExfil},
        {"WinHttpSendRequest", ApiCategory::NetworkExfil},
        {"WinHttpReceiveResponse", ApiCategory::NetworkExfil},
        {"URLDownloadToFileA", ApiCategory::NetworkExfil},
        {"URLDownloadToFileW", ApiCategory::NetworkExfil},
        {"URLDownloadToCacheFileA", ApiCategory::NetworkExfil},
        {"URLDownloadToCacheFileW", ApiCategory::NetworkExfil},
        {"WSAStartup", ApiCategory::NetworkExfil},
        {"connect", ApiCategory::NetworkExfil},
        {"send", ApiCategory::NetworkExfil},

        {"RegSetValueExA", ApiCategory::PersistenceApi},
        {"RegSetValueExW", ApiCategory::PersistenceApi},
        {"RegCreateKeyExA", ApiCategory::PersistenceApi},
        {"RegCreateKeyExW", ApiCategory::PersistenceApi},
        {"CreateServiceA", ApiCategory::PersistenceApi},
        {"CreateServiceW", ApiCategory::PersistenceApi},
        {"StartServiceA", ApiCategory::PersistenceApi},
        {"StartServiceW", ApiCategory::PersistenceApi},
        {"ChangeServiceConfigA", ApiCategory::PersistenceApi},
        {"ChangeServiceConfigW", ApiCategory::PersistenceApi},

        {"IsDebuggerPresent", ApiCategory::EvasionAntiDebug},
        {"CheckRemoteDebuggerPresent", ApiCategory::EvasionAntiDebug},
        {"NtQueryInformationProcess", ApiCategory::EvasionAntiDebug},
        {"NtSetInformationThread", ApiCategory::EvasionAntiDebug},
        {"AddVectoredExceptionHandler", ApiCategory::EvasionAntiDebug},
        {"NtDelayExecution", ApiCategory::EvasionAntiDebug},
        {"AmsiScanBuffer", ApiCategory::EvasionAntiDebug},
        {"EtwEventWrite", ApiCategory::EvasionAntiDebug},

        {"CreateProcessA", ApiCategory::ProcessExecution},
        {"CreateProcessW", ApiCategory::ProcessExecution},
        {"CreateProcessAsUserW", ApiCategory::ProcessExecution},
        {"ShellExecuteA", ApiCategory::ProcessExecution},
        {"ShellExecuteW", ApiCategory::ProcessExecution},
        {"ShellExecuteExA", ApiCategory::ProcessExecution},
        {"ShellExecuteExW", ApiCategory::ProcessExecution},
        {"WinExec", ApiCategory::ProcessExecution},
    };
    const auto it = kMap.find(fn);
    return (it != kMap.end()) ? it->second : ApiCategory::Normal;
}

PeInfo parsePe(const uint8_t* data, size_t bufferSize, uint64_t totalFileSize) {
    PeInfo pe;
    if (!hasPeMagic(data, bufferSize)) return pe;

    IMAGE_DOS_HEADER dos{};
    readAt(data, bufferSize, 0, dos);
    const uint64_t fhOff = static_cast<uint64_t>(dos.e_lfanew) + sizeof(uint32_t);

    pe.isPe = true;
    IMAGE_FILE_HEADER fh{};
    if (!readAt(data, bufferSize, fhOff, fh)) {
        pe.parseError = "IMAGE_FILE_HEADER truncado";
        return pe;
    }

    pe.machine = fh.Machine;
    pe.architectureLabel = machineLabel(fh.Machine);
    pe.timeDateStamp = fh.TimeDateStamp;
    pe.isDll = (fh.Characteristics & IMAGE_FILE_DLL) != 0;

    const uint64_t optOff = fhOff + sizeof(IMAGE_FILE_HEADER);
    uint16_t optMagic = 0;
    if (!readAt(data, bufferSize, optOff, optMagic)) {
        pe.parseError = "Optional Header truncado";
        return pe;
    }

    uint16_t dllChars = 0;
    uint32_t dirCount = 0;
    std::array<IMAGE_DATA_DIRECTORY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES> dirs{};

    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        pe.is64Bit = true;
        if (optOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) > bufferSize) {
            pe.parseError = "Optional Header PE32+ incompleto";
            return pe;
        }
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, data + optOff, std::min<size_t>(sizeof(opt), bufferSize - static_cast<size_t>(optOff)));
        pe.entryPointRva = opt.AddressOfEntryPoint;
        pe.imageBase = opt.ImageBase;
        pe.sizeOfImage = opt.SizeOfImage;
        pe.subsystem = opt.Subsystem;
        pe.sizeOfHeaders = opt.SizeOfHeaders;
        dllChars = opt.DllCharacteristics;
        dirCount = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < dirCount; ++i) {
            readAt(data, bufferSize, optOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) + i * sizeof(IMAGE_DATA_DIRECTORY), dirs[i]);
        }
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (optOff + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) > bufferSize) {
            pe.parseError = "Optional Header PE32 incompleto";
            return pe;
        }
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, data + optOff, std::min<size_t>(sizeof(opt), bufferSize - static_cast<size_t>(optOff)));
        pe.entryPointRva = opt.AddressOfEntryPoint;
        pe.imageBase = opt.ImageBase;
        pe.sizeOfImage = opt.SizeOfImage;
        pe.subsystem = opt.Subsystem;
        pe.sizeOfHeaders = opt.SizeOfHeaders;
        dllChars = opt.DllCharacteristics;
        dirCount = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < dirCount; ++i) {
            readAt(data, bufferSize, optOff + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) + i * sizeof(IMAGE_DATA_DIRECTORY), dirs[i]);
        }
    } else {
        pe.parseError = "Magic de Optional Header desconhecido";
        return pe;
    }

    pe.subsystemLabel = subsystemLabel(pe.subsystem);
    pe.isDriver = (pe.subsystem == IMAGE_SUBSYSTEM_NATIVE);
    pe.hasAslr = (dllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
    pe.hasDep = (dllChars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
    pe.hasCfg = (dllChars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;

    if (dirCount > IMAGE_DIRECTORY_ENTRY_SECURITY) {
        pe.hasSecurityDirectory = dirs[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress != 0 &&
                                  dirs[IMAGE_DIRECTORY_ENTRY_SECURITY].Size != 0;
    }
    if (dirCount > IMAGE_DIRECTORY_ENTRY_DEBUG) {
        pe.hasDebugInfo = dirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress != 0 &&
                          dirs[IMAGE_DIRECTORY_ENTRY_DEBUG].Size != 0;
    }
    if (dirCount > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
        dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0 &&
        dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size != 0) {
        pe.isDotNet = true;
        pe.clrDirectoryRva = dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress;
        pe.clrDirectorySize = dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size;
    }

    const uint64_t secOff = optOff + fh.SizeOfOptionalHeader;
    const uint32_t secCount = std::min<uint32_t>(fh.NumberOfSections, kMaxSections);
    pe.sections.reserve(secCount);

    uint64_t maxRawEnd = pe.sizeOfHeaders;
    int epSection = -1;
    for (uint32_t i = 0; i < secCount; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!readAt(data, bufferSize, secOff + static_cast<uint64_t>(i) * sizeof(sh), sh)) break;

        PeSectionInfo sec;
        sec.name = cleanSectionName(sh.Name);
        sec.virtualAddress = sh.VirtualAddress;
        sec.virtualSize = sh.Misc.VirtualSize;
        sec.rawAddress = sh.PointerToRawData;
        sec.rawSize = sh.SizeOfRawData;
        sec.characteristics = sh.Characteristics;
        sec.isReadable = (sh.Characteristics & IMAGE_SCN_MEM_READ) != 0;
        sec.isWritable = (sh.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        sec.isExecutable = (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;

        if (sec.rawSize > 0 && sec.rawAddress < bufferSize) {
            const size_t avail = std::min<size_t>(sec.rawSize, bufferSize - static_cast<size_t>(sec.rawAddress));
            sec.entropy = crypto::shannonEntropy(data + sec.rawAddress, avail);
            pe.maxSectionEntropy = std::max(pe.maxSectionEntropy, sec.entropy);
        }

        const uint64_t rawEnd = static_cast<uint64_t>(sec.rawAddress) + sec.rawSize;
        if (sec.rawSize > 0 && rawEnd > maxRawEnd) maxRawEnd = rawEnd;

        const uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
        if (pe.entryPointRva != 0 && pe.entryPointRva >= sec.virtualAddress &&
            pe.entryPointRva < static_cast<uint64_t>(sec.virtualAddress) + span) {
            sec.containsEntryPoint = true;
            epSection = static_cast<int>(i);
        }

        const std::string packer = matchPackerName(sec.name);
        if (!packer.empty()) {
            sec.isPackerSection = true;
            pe.hasPackerSignature = true;
            if (pe.detectedPacker.empty()) pe.detectedPacker = packer;
            sec.note = "Packer: " + packer;
        }
        if (sec.isWritable && sec.isExecutable) {
            pe.hasRwxSection = true;
            if (!sec.note.empty()) sec.note += " | ";
            sec.note += "RWX";
        } else if (sec.entropy >= 7.2) {
            if (!sec.note.empty()) sec.note += " | ";
            sec.note += "Alta entropia";
        }

        pe.sections.push_back(std::move(sec));
    }

    if (epSection >= 0) {
        const auto& ep = pe.sections[static_cast<size_t>(epSection)];
        const std::string lower = text::toLowerAscii(ep.name);
        const bool standard = lower == ".text" || lower == "code" || lower == ".code" ||
                              lower == "init" || lower == "page" || lower == ".textbss";
        if (!standard && (ep.isWritable || ep.isPackerSection || ep.entropy >= 7.0)) {
            pe.entryPointOutsideCode = true;
        }
    }

    if (dirCount > IMAGE_DIRECTORY_ENTRY_TLS && dirs[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0) {
        detectTlsCallbacks(data, bufferSize, dirs[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress, pe);
    }

    // Exclude Authenticode PKCS#7 blob from overlay calculations.
    uint64_t imageEnd = maxRawEnd;
    if (pe.hasSecurityDirectory) {
        const auto& sd = dirs[IMAGE_DIRECTORY_ENTRY_SECURITY];
        const uint64_t sdEnd = static_cast<uint64_t>(sd.VirtualAddress) + sd.Size;
        if (sd.VirtualAddress >= maxRawEnd && sdEnd <= totalFileSize) imageEnd = sdEnd;
    }
    const uint64_t fileTotal = totalFileSize > 0 ? totalFileSize : bufferSize;
    if (imageEnd < fileTotal && (fileTotal - imageEnd) >= 4096) {
        pe.hasOverlay = true;
        pe.overlayOffset = imageEnd;
        pe.overlaySize = fileTotal - imageEnd;
        if (imageEnd < bufferSize) {
            const size_t sample = std::min<size_t>(
                static_cast<size_t>(pe.overlaySize),
                std::min<size_t>(bufferSize - static_cast<size_t>(imageEnd), 2u * 1024u * 1024u));
            pe.overlayEntropy = crypto::shannonEntropy(data + imageEnd, sample);
        }
    }

    parseImportDirectories(data, bufferSize, dirs, dirCount, pe);
    pe.isValid = true;
    return pe;
}

} // namespace crivo::engine
