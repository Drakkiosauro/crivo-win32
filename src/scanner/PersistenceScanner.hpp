// Audits Windows persistence mechanisms and provides backup-backed disable/remove and rollback.
#pragma once

#include "core/Types.hpp"
#include "engine/FileAnalyzer.hpp"

#include <atomic>
#include <string>
#include <vector>

namespace crivo::scanner {

struct PersistenceOpResult {
    bool success = false;
    std::string message;
};

class PersistenceScanner {
public:
    PersistenceScanner(engine::FileAnalyzer& analyzer, std::string backupDirUtf8);

    std::vector<PersistenceItem> runAudit(const std::atomic<bool>* cancelFlag = nullptr) const;

    // Removes Run/RunOnce/IFEO values or disables Scheduled Tasks/Services, saving a JSON rollback file.
    PersistenceOpResult remediate(const PersistenceItem& item) const;
    std::vector<PersistenceBackup> listBackups() const;
    PersistenceOpResult restoreBackup(const std::string& backupId) const;
    PersistenceOpResult deleteBackup(const std::string& backupId) const;

    static std::string detectSuspiciousCommand(const std::string& exePath, const std::string& args, const std::string& fullCmd);

private:
    void scanRunKey(void* rootKey, const char* rootName, const std::string& subKey,
                    PersistenceKind kind, const char* label, uint32_t wowFlags,
                    std::vector<PersistenceItem>& out) const;
    void scanStartupFolder(const std::string& folder, const char* label, std::vector<PersistenceItem>& out) const;
    void scanScheduledTasks(std::vector<PersistenceItem>& out, const std::atomic<bool>* cancelFlag) const;
    void scanServices(std::vector<PersistenceItem>& out, const std::atomic<bool>* cancelFlag) const;
    void scanWinlogon(std::vector<PersistenceItem>& out) const;
    void scanIfeo(std::vector<PersistenceItem>& out) const;
    void scanWmiSubscriptions(std::vector<PersistenceItem>& out) const;
    void evaluate(PersistenceItem& item) const;

    bool saveBackup(const PersistenceBackup& backup) const;

    engine::FileAnalyzer& analyzer_;
    std::string backupDir_;
};

} // namespace crivo::scanner
