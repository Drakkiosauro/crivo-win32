// Uses Toolhelp32, PEB ReadProcessMemory (command line) and IP Helper TCP/UDP tables.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>

#include "monitor/ProcessMonitor.hpp"
#include "core/Text.hpp"
#include "core/TrustVerifier.hpp"
#include "core/WinPath.hpp"
#include "scanner/PersistenceScanner.hpp"

#include <algorithm>
#include <cstdio>
#include <unordered_map>
#include <vector>

namespace crivo::monitor {

namespace {

const char* tcpStateLabel(DWORD state) noexcept {
    switch (state) {
        case MIB_TCP_STATE_CLOSED:     return "CLOSED";
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:    return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default:                       return "UNKNOWN";
    }
}

std::string formatIpv4(DWORD addrNetOrder) {
    char buf[INET_ADDRSTRLEN]{};
    in_addr a{};
    a.S_un.S_addr = addrNetOrder;
    return inet_ntop(AF_INET, &a, buf, sizeof(buf)) ? std::string(buf) : "0.0.0.0";
}

bool isPublicIpv4(DWORD addrNetOrder) noexcept {
    const uint32_t ip = ntohl(addrNetOrder);
    if (ip == 0) return false;
    const uint8_t b0 = static_cast<uint8_t>((ip >> 24) & 0xFF);
    const uint8_t b1 = static_cast<uint8_t>((ip >> 16) & 0xFF);
    if (b0 == 127 || b0 == 10 || b0 == 0) return false;
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return false;
    if (b0 == 192 && b1 == 168) return false;
    if (b0 == 169 && b1 == 254) return false;
    return true;
}

std::unordered_map<uint32_t, std::vector<NetEndpoint>> snapshotSockets(uint32_t& totalOut, uint32_t& extOut) {
    std::unordered_map<uint32_t, std::vector<NetEndpoint>> byPid;
    totalOut = 0;
    extOut = 0;

    DWORD tcpSize = 0;
    if (GetExtendedTcpTable(nullptr, &tcpSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && tcpSize > 0) {
        std::vector<BYTE> buf(tcpSize);
        if (GetExtendedTcpTable(buf.data(), &tcpSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                NetEndpoint ep;
                ep.protocol = "TCP";
                ep.localAddr = formatIpv4(r.dwLocalAddr);
                ep.localPort = ntohs(static_cast<u_short>(r.dwLocalPort));
                ep.remoteAddr = formatIpv4(r.dwRemoteAddr);
                ep.remotePort = (r.dwState == MIB_TCP_STATE_LISTEN) ? 0 : ntohs(static_cast<u_short>(r.dwRemotePort));
                ep.state = tcpStateLabel(r.dwState);
                ep.isExternal = (r.dwState != MIB_TCP_STATE_LISTEN) && isPublicIpv4(r.dwRemoteAddr);
                ++totalOut;
                if (ep.isExternal) ++extOut;
                byPid[r.dwOwningPid].push_back(std::move(ep));
            }
        }
    }

    DWORD tcp6Size = 0;
    if (GetExtendedTcpTable(nullptr, &tcp6Size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && tcp6Size > 0) {
        std::vector<BYTE> buf(tcp6Size);
        if (GetExtendedTcpTable(buf.data(), &tcp6Size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                char loc[INET6_ADDRSTRLEN]{}, rem[INET6_ADDRSTRLEN]{};
                inet_ntop(AF_INET6, r.ucLocalAddr, loc, sizeof(loc));
                inet_ntop(AF_INET6, r.ucRemoteAddr, rem, sizeof(rem));
                const bool zeroOrLoop = (std::string_view(rem) == "::" || std::string_view(rem) == "::1");
                const bool linkLocal = (r.ucRemoteAddr[0] == 0xFE && (r.ucRemoteAddr[1] & 0xC0) == 0x80);
                NetEndpoint ep;
                ep.protocol = "TCP6";
                ep.localAddr = loc;
                ep.localPort = ntohs(static_cast<u_short>(r.dwLocalPort));
                ep.remoteAddr = rem;
                ep.remotePort = (r.dwState == MIB_TCP_STATE_LISTEN) ? 0 : ntohs(static_cast<u_short>(r.dwRemotePort));
                ep.state = tcpStateLabel(r.dwState);
                ep.isExternal = (r.dwState != MIB_TCP_STATE_LISTEN) && !zeroOrLoop && !linkLocal;
                ++totalOut;
                if (ep.isExternal) ++extOut;
                byPid[r.dwOwningPid].push_back(std::move(ep));
            }
        }
    }

    DWORD udpSize = 0;
    if (GetExtendedUdpTable(nullptr, &udpSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && udpSize > 0) {
        std::vector<BYTE> buf(udpSize);
        if (GetExtendedUdpTable(buf.data(), &udpSize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                NetEndpoint ep;
                ep.protocol = "UDP";
                ep.localAddr = formatIpv4(r.dwLocalAddr);
                ep.localPort = ntohs(static_cast<u_short>(r.dwLocalPort));
                ep.remoteAddr = "*";
                ep.state = "BOUND";
                ++totalOut;
                byPid[r.dwOwningPid].push_back(std::move(ep));
            }
        }
    }

    return byPid;
}

// Reads remote process PEB command line when PROCESS_VM_READ is granted.
std::string readProcessCommandLine(uint32_t pid) {
    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!proc) return {};

    std::string out;
    PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    if (NtQueryInformationProcess(proc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) == 0 && pbi.PebBaseAddress) {
        PEB peb{};
        SIZE_T got = 0;
        if (ReadProcessMemory(proc, pbi.PebBaseAddress, &peb, sizeof(peb), &got) && peb.ProcessParameters) {
            RTL_USER_PROCESS_PARAMETERS params{};
            if (ReadProcessMemory(proc, peb.ProcessParameters, &params, sizeof(params), &got) &&
                params.CommandLine.Buffer && params.CommandLine.Length > 0 && params.CommandLine.Length < 16384) {
                std::wstring wide(params.CommandLine.Length / sizeof(wchar_t), L'\0');
                if (ReadProcessMemory(proc, params.CommandLine.Buffer, wide.data(), params.CommandLine.Length, &got)) {
                    while (!wide.empty() && wide.back() == L'\0') wide.pop_back();
                    out = text::toUtf8(wide);
                }
            }
        }
    }
    CloseHandle(proc);
    return out;
}

} // namespace

ProcessSnapshot ProcessMonitor::capture(bool verifySignatures) {
    ProcessSnapshot snap;
    snap.capturedAtUnix = text::nowUnixSeconds();

    auto sockets = snapshotSockets(snap.totalConnections, snap.externalConnections);

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return snap;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue; // System Idle Process

            ProcessInfo pi;
            pi.pid = pe.th32ProcessID;
            pi.parentPid = pe.th32ParentProcessID;
            pi.threadCount = pe.cntThreads;
            pi.name = text::toUtf8(pe.szExeFile);

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.pid);
            if (hProc) {
                wchar_t pathBuf[MAX_PATH * 2]{};
                DWORD len = static_cast<DWORD>(std::size(pathBuf));
                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &len) && len > 0) {
                    pi.imagePath = text::toUtf8(std::wstring_view(pathBuf, len));
                }

                PROCESS_MEMORY_COUNTERS pmc{};
                pmc.cb = sizeof(pmc);
                if (GetProcessMemoryInfo(hProc, &pmc, sizeof(pmc))) {
                    pi.workingSetBytes = pmc.WorkingSetSize;
                    snap.totalWorkingSetBytes += pi.workingSetBytes;
                }

                HANDLE tok = nullptr;
                if (OpenProcessToken(hProc, TOKEN_QUERY, &tok)) {
                    TOKEN_ELEVATION elev{};
                    DWORD cb = 0;
                    if (GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &cb)) {
                        pi.elevated = elev.TokenIsElevated != 0;
                    }
                    CloseHandle(tok);
                }
                CloseHandle(hProc);
            } else {
                pi.accessDenied = true;
            }

            if (!pi.accessDenied) {
                pi.commandLine = readProcessCommandLine(pi.pid);
            }

            if (auto it = sockets.find(pi.pid); it != sockets.end()) {
                pi.connections = std::move(it->second);
                for (const auto& ep : pi.connections) {
                    if (ep.isExternal) ++pi.externalConnCount;
                }
            }

            if (verifySignatures && !pi.imagePath.empty()) {
                const std::string key = winpath::normalizeLower(pi.imagePath);
                CachedSig cached;
                bool found = false;
                {
                    std::lock_guard<std::mutex> lock(sigMutex_);
                    if (auto it = sigCache_.find(key); it != sigCache_.end()) {
                        cached = it->second;
                        found = true;
                    }
                }
                if (!found) {
                    const SignatureInfo si = trust::verifyAuthenticode(pi.imagePath);
                    cached = {si.status, si.signerName};
                    std::lock_guard<std::mutex> lock(sigMutex_);
                    sigCache_[key] = cached;
                }
                pi.signatureStatus = cached.status;
                pi.signerName = cached.signer;
            }

            const bool signedOk = pi.signatureStatus == SignatureStatus::ValidTrustedVendor ||
                                  pi.signatureStatus == SignatureStatus::ValidOther;
            if (!pi.imagePath.empty() && pi.signatureStatus == SignatureStatus::Unsigned) {
                ++snap.unsignedCount;
            }

            pi.suspiciousPath = !signedOk && winpath::isHighRiskUserFolder(pi.imagePath);
            const std::string cmdFlag = scanner::PersistenceScanner::detectSuspiciousCommand(pi.imagePath, "", pi.commandLine);
            pi.suspiciousCmd = !cmdFlag.empty();

            if (pi.suspiciousCmd) {
                pi.note = "Comando: " + cmdFlag;
                ++snap.flaggedCount;
            } else if (pi.suspiciousPath && pi.externalConnCount > 0) {
                pi.note = "Sem assinatura em pasta de usuário com conexão externa";
                ++snap.flaggedCount;
            } else if (pi.suspiciousPath) {
                pi.note = "Sem assinatura em pasta temporária ou do usuário";
                ++snap.flaggedCount;
            } else if (pi.signatureStatus == SignatureStatus::InvalidTampered) {
                pi.note = "Assinatura digital adulterada";
                ++snap.flaggedCount;
            }

            snap.processes.push_back(std::move(pi));
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);

    std::stable_sort(snap.processes.begin(), snap.processes.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        const int af = (!a.note.empty() ? 2 : 0) + (a.externalConnCount > 0 ? 1 : 0);
        const int bf = (!b.note.empty() ? 2 : 0) + (b.externalConnCount > 0 ? 1 : 0);
        if (af != bf) return af > bf;
        if (a.workingSetBytes != b.workingSetBytes) return a.workingSetBytes > b.workingSetBytes;
        return text::toLowerAscii(a.name) < text::toLowerAscii(b.name);
    });

    return snap;
}

bool ProcessMonitor::terminate(uint32_t pid, std::string& outError) {
    if (pid <= 4 || pid == GetCurrentProcessId()) {
        outError = "Processo protegido.";
        return false;
    }
    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) {
        outError = "Sem permissão para encerrar PID " + std::to_string(pid) + " (abra como Administrador).";
        return false;
    }
    const BOOL ok = TerminateProcess(hProc, 1);
    const DWORD err = GetLastError();
    CloseHandle(hProc);
    if (!ok) {
        outError = "TerminateProcess falhou (" + winpath::formatWinError(err) + ").";
        return false;
    }
    return true;
}

} // namespace crivo::monitor
