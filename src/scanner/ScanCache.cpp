// Batched SQLite3 cache implementation so bulk disk scans avoid per-file transaction commits.
#include "scanner/ScanCache.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <sqlite3.h>
#include <filesystem>

namespace crivo::scanner {

namespace {
constexpr size_t kBatchSize = 256;
} // namespace

ScanCache::ScanCache(std::string dbPathUtf8)
    : dbPath_(std::move(dbPathUtf8)) {
    pending_.reserve(kBatchSize);
}

ScanCache::~ScanCache() {
    close();
}

bool ScanCache::open() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_) return true;

    const std::filesystem::path p(text::toWide(dbPath_));
    std::error_code ec;
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);

    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    if (sqlite3_open_v2(dbPath_.c_str(), &db_, flags, nullptr) != SQLITE_OK) {
        if (db_) { sqlite3_close(db_); db_ = nullptr; }
        return false;
    }
    sqlite3_busy_timeout(db_, 3000);

    static constexpr const char* kSchema = R"sql(
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -16384;

        CREATE TABLE IF NOT EXISTS file_cache (
            path_norm       TEXT PRIMARY KEY,
            original_path   TEXT NOT NULL,
            file_size       INTEGER NOT NULL,
            last_write_time INTEGER NOT NULL,
            sha256          TEXT NOT NULL,
            verdict         INTEGER NOT NULL,
            risk_score      INTEGER NOT NULL,
            classification  TEXT NOT NULL,
            summary         TEXT NOT NULL,
            sig_status      INTEGER NOT NULL,
            signer_name     TEXT NOT NULL,
            sensitivity     INTEGER NOT NULL,
            engine_version  INTEGER NOT NULL,
            scanned_at      INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_file_cache_sha ON file_cache(sha256);
    )sql";

    char* err = nullptr;
    if (sqlite3_exec(db_, kSchema, nullptr, nullptr, &err) != SQLITE_OK) {
        if (err) sqlite3_free(err);
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }

    static constexpr const char* kLookup =
        "SELECT sha256, verdict, risk_score, classification, summary, sig_status, signer_name, scanned_at "
        "FROM file_cache WHERE path_norm=?1 AND file_size=?2 AND last_write_time=?3 AND sensitivity=?4 AND engine_version=?5;";

    static constexpr const char* kUpsert =
        "INSERT INTO file_cache (path_norm, original_path, file_size, last_write_time, sha256, verdict, risk_score, "
        "classification, summary, sig_status, signer_name, sensitivity, engine_version, scanned_at) "
        "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14) "
        "ON CONFLICT(path_norm) DO UPDATE SET original_path=excluded.original_path, file_size=excluded.file_size, "
        "last_write_time=excluded.last_write_time, sha256=excluded.sha256, verdict=excluded.verdict, "
        "risk_score=excluded.risk_score, classification=excluded.classification, summary=excluded.summary, "
        "sig_status=excluded.sig_status, signer_name=excluded.signer_name, sensitivity=excluded.sensitivity, "
        "engine_version=excluded.engine_version, scanned_at=excluded.scanned_at;";

    if (sqlite3_prepare_v2(db_, kLookup, -1, &lookupStmt_, nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(db_, kUpsert, -1, &upsertStmt_, nullptr) != SQLITE_OK) {
        if (lookupStmt_) { sqlite3_finalize(lookupStmt_); lookupStmt_ = nullptr; }
        if (upsertStmt_) { sqlite3_finalize(upsertStmt_); upsertStmt_ = nullptr; }
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    return true;
}

void ScanCache::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_) return;
    flushLocked();
    if (lookupStmt_) { sqlite3_finalize(lookupStmt_); lookupStmt_ = nullptr; }
    if (upsertStmt_) { sqlite3_finalize(upsertStmt_); upsertStmt_ = nullptr; }
    sqlite3_close(db_);
    db_ = nullptr;
}

bool ScanCache::lookup(
    const std::string& filePathUtf8,
    uint64_t fileSize,
    uint64_t lastWriteTime,
    Sensitivity sensitivity,
    CachedVerdict& out) {
    const std::string norm = winpath::normalizeLower(filePathUtf8);
    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || !lookupStmt_) return false;

    sqlite3_reset(lookupStmt_);
    sqlite3_clear_bindings(lookupStmt_);
    sqlite3_bind_text(lookupStmt_, 1, norm.c_str(), static_cast<int>(norm.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(lookupStmt_, 2, static_cast<sqlite3_int64>(fileSize));
    sqlite3_bind_int64(lookupStmt_, 3, static_cast<sqlite3_int64>(lastWriteTime));
    sqlite3_bind_int(lookupStmt_, 4, static_cast<int>(sensitivity));
    sqlite3_bind_int(lookupStmt_, 5, static_cast<int>(kEngineVersion));

    bool hit = false;
    if (sqlite3_step(lookupStmt_) == SQLITE_ROW) {
        auto col = [&](int i) -> std::string {
            const unsigned char* s = sqlite3_column_text(lookupStmt_, i);
            const int n = sqlite3_column_bytes(lookupStmt_, i);
            return (s && n > 0) ? std::string(reinterpret_cast<const char*>(s), static_cast<size_t>(n)) : std::string{};
        };
        out.sha256 = col(0);
        out.verdict = static_cast<Verdict>(sqlite3_column_int(lookupStmt_, 1));
        out.riskScore = sqlite3_column_int(lookupStmt_, 2);
        out.classification = col(3);
        out.summary = col(4);
        out.signatureStatus = static_cast<SignatureStatus>(sqlite3_column_int(lookupStmt_, 5));
        out.signerName = col(6);
        out.scannedAtUnix = sqlite3_column_int64(lookupStmt_, 7);
        hit = true;
    }
    sqlite3_reset(lookupStmt_);
    return hit;
}

void ScanCache::put(const AnalysisResult& r, Sensitivity sensitivity) {
    if (r.verdict == Verdict::Error || r.filePath.empty()) return;

    PendingRow row{
        winpath::normalizeLower(r.filePath), r.filePath, r.fileSize, r.lastWriteTime,
        r.sha256, static_cast<int>(r.verdict), r.riskScore, r.classification, r.summary,
        static_cast<int>(r.signature.status), r.signature.signerName,
        static_cast<int>(sensitivity), r.analyzedAtUnix > 0 ? r.analyzedAtUnix : text::nowUnixSeconds()
    };

    std::lock_guard<std::mutex> lock(mutex_);
    if (!db_ || !upsertStmt_) return;
    pending_.push_back(std::move(row));
    if (pending_.size() >= kBatchSize) flushLocked();
}

void ScanCache::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    flushLocked();
}

void ScanCache::flushLocked() {
    if (!db_ || !upsertStmt_ || pending_.empty()) {
        pending_.clear();
        return;
    }
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE TRANSACTION;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        pending_.clear();
        return;
    }
    for (const auto& row : pending_) {
        sqlite3_reset(upsertStmt_);
        sqlite3_clear_bindings(upsertStmt_);
        sqlite3_bind_text(upsertStmt_, 1, row.pathNorm.c_str(), static_cast<int>(row.pathNorm.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(upsertStmt_, 2, row.originalPath.c_str(), static_cast<int>(row.originalPath.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(upsertStmt_, 3, static_cast<sqlite3_int64>(row.fileSize));
        sqlite3_bind_int64(upsertStmt_, 4, static_cast<sqlite3_int64>(row.lastWriteTime));
        sqlite3_bind_text(upsertStmt_, 5, row.sha256.c_str(), static_cast<int>(row.sha256.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(upsertStmt_, 6, row.verdict);
        sqlite3_bind_int(upsertStmt_, 7, row.riskScore);
        sqlite3_bind_text(upsertStmt_, 8, row.classification.c_str(), static_cast<int>(row.classification.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(upsertStmt_, 9, row.summary.c_str(), static_cast<int>(row.summary.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(upsertStmt_, 10, row.sigStatus);
        sqlite3_bind_text(upsertStmt_, 11, row.signerName.c_str(), static_cast<int>(row.signerName.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(upsertStmt_, 12, row.sensitivity);
        sqlite3_bind_int(upsertStmt_, 13, static_cast<int>(kEngineVersion));
        sqlite3_bind_int64(upsertStmt_, 14, row.scannedAt);
        sqlite3_step(upsertStmt_);
    }
    sqlite3_reset(upsertStmt_);
    sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr);
    pending_.clear();
}

void ScanCache::invalidatePath(const std::string& filePathUtf8) {
    const std::string norm = winpath::normalizeLower(filePathUtf8);
    std::lock_guard<std::mutex> lock(mutex_);
    flushLocked();
    if (!db_) return;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "DELETE FROM file_cache WHERE path_norm=?1;", -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, norm.c_str(), static_cast<int>(norm.size()), SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
}

bool ScanCache::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    pending_.clear();
    return db_ && sqlite3_exec(db_, "DELETE FROM file_cache; VACUUM;", nullptr, nullptr, nullptr) == SQLITE_OK;
}

CacheStats ScanCache::stats() {
    CacheStats s;
    std::lock_guard<std::mutex> lock(mutex_);
    flushLocked();
    if (db_) {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM file_cache;", -1, &stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) s.entryCount = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
            sqlite3_finalize(stmt);
        }
    }
    std::error_code ec;
    const std::filesystem::path mainDb(text::toWide(dbPath_));
    if (std::filesystem::exists(mainDb, ec)) s.dbSizeBytes += std::filesystem::file_size(mainDb, ec);
    const std::filesystem::path wal(text::toWide(dbPath_ + "-wal"));
    if (std::filesystem::exists(wal, ec)) s.dbSizeBytes += std::filesystem::file_size(wal, ec);
    return s;
}

} // namespace crivo::scanner
