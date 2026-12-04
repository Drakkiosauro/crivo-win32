// Rolling-XOR quarantine vault (.crv containers + JSON metadata sidecars).
#pragma once

#include "core/Types.hpp"

#include <mutex>
#include <string>
#include <vector>

namespace crivo::quarantine {

struct OpResult {
    bool success = false;
    std::string id;
    std::string message;
};

class QuarantineManager {
public:
    explicit QuarantineManager(std::string vaultDirUtf8);

    void refresh();
    std::vector<QuarantineEntry> list() const;
    size_t count() const;
    uint64_t totalBytes() const;
    const std::string& directory() const noexcept { return vaultDir_; }

    OpResult isolate(const AnalysisResult& analysis);
    OpResult isolateFile(const std::string& filePathUtf8, const std::string& reason);
    OpResult restore(const std::string& id, bool overwriteExisting = false);
    OpResult removePermanently(const std::string& id);

private:
    std::string generateId() const;
    bool readMetadata(const std::string& jsonPath, QuarantineEntry& out) const;
    bool writeMetadata(const std::string& jsonPath, const QuarantineEntry& entry) const;

    std::string vaultDir_;
    mutable std::mutex mutex_;
    std::vector<QuarantineEntry> entries_;
};

} // namespace crivo::quarantine
