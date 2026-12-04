// Thread-safe SQLite3 WAL cache keyed by (path, size, last_write_time, sensitivity, engine_version).
#pragma once

#include "core/Types.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace crivo::scanner {

struct CacheStats {
    uint64_t entryCount = 0;
    uint64_t dbSizeBytes = 0;
};

struct CachedVerdict {
    std::string sha256;
    Verdict verdict = Verdict::Clean;
    int riskScore = 0;
    std::string classification;
    std::string summary;
    SignatureStatus signatureStatus = SignatureStatus::NotChecked;
    std::string signerName;
    int64_t scannedAtUnix = 0;
};

class ScanCache {
public:
    explicit ScanCache(std::string dbPathUtf8);
    ~ScanCache();

    ScanCache(const ScanCache&) = delete;
    ScanCache& operator=(const ScanCache&) = delete;

    bool open();
    void close();

    bool lookup(
        const std::string& filePathUtf8,
        uint64_t fileSize,
        uint64_t lastWriteTime,
        Sensitivity sensitivity,
        CachedVerdict& out);

    void put(const AnalysisResult& result, Sensitivity sensitivity);
    void flush();
    void invalidatePath(const std::string& filePathUtf8);
    bool clear();
    CacheStats stats();
    const std::string& path() const noexcept { return dbPath_; }

private:
    struct PendingRow {
        std::string pathNorm;
        std::string originalPath;
        uint64_t fileSize = 0;
        uint64_t lastWriteTime = 0;
        std::string sha256;
        int verdict = 0;
        int riskScore = 0;
        std::string classification;
        std::string summary;
        int sigStatus = 0;
        std::string signerName;
        int sensitivity = 0;
        int64_t scannedAt = 0;
    };

    void flushLocked();

    std::string dbPath_;
    mutable std::mutex mutex_;
    sqlite3* db_ = nullptr;
    sqlite3_stmt* lookupStmt_ = nullptr;
    sqlite3_stmt* upsertStmt_ = nullptr;
    std::vector<PendingRow> pending_;
};

} // namespace crivo::scanner
