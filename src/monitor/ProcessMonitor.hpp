// Live Windows process snapshot correlated with active TCP/UDP sockets and cached signatures.
#pragma once

#include "core/Types.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace crivo::monitor {

struct ProcessSnapshot {
    std::vector<ProcessInfo> processes;
    uint32_t totalConnections = 0;
    uint32_t externalConnections = 0;
    uint32_t unsignedCount = 0;
    uint32_t flaggedCount = 0;
    uint64_t totalWorkingSetBytes = 0;
    int64_t capturedAtUnix = 0;
};

class ProcessMonitor {
public:
    ProcessSnapshot capture(bool verifySignatures = true);
    static bool terminate(uint32_t pid, std::string& outError);

private:
    struct CachedSig {
        SignatureStatus status = SignatureStatus::NotChecked;
        std::string signer;
    };

    std::mutex sigMutex_;
    std::unordered_map<std::string, CachedSig> sigCache_;
};

} // namespace crivo::monitor
