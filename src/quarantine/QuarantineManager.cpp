// Streams quarantined files through a per-file CSPRNG rolling XOR mask to block accidental execution.
#include "quarantine/QuarantineManager.hpp"

#include "core/Crypto.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <windows.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace crivo::quarantine {

using nlohmann::json;

namespace {

#pragma pack(push, 1)
struct VaultHeader {
    char magic[8];
    uint32_t version;
    uint32_t flags;
    uint64_t originalSize;
    uint8_t xorKey[32];
};
#pragma pack(pop)

static_assert(sizeof(VaultHeader) == 56);

constexpr char kMagic[8] = { 'C', 'R', 'I', 'V', 'O', 'Q', '0', '1' };
constexpr size_t kChunkBytes = 256u * 1024u;

void applyXor(uint8_t* data, size_t len, uint64_t baseOffset, const uint8_t key[32]) noexcept {
    for (size_t i = 0; i < len; ++i) {
        const uint64_t idx = baseOffset + i;
        data[i] ^= static_cast<uint8_t>(key[idx & 31u] ^ ((idx * 131ull + 0x5Aull) & 0xFFull));
    }
}

bool deleteForce(const std::wstring& path, DWORD* outErr = nullptr) {
    if (DeleteFileW(path.c_str())) return true;
    DWORD err = GetLastError();
    if (err == ERROR_ACCESS_DENIED) {
        const DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES) {
            SetFileAttributesW(path.c_str(), attrs & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM));
            if (DeleteFileW(path.c_str())) return true;
            err = GetLastError();
        }
    }
    if (outErr) *outErr = err;
    return false;
}

} // namespace

QuarantineManager::QuarantineManager(std::string vaultDirUtf8)
    : vaultDir_(std::move(vaultDirUtf8)) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(text::toWide(vaultDir_)), ec);
    refresh();
}

std::string QuarantineManager::generateId() const {
    std::array<uint8_t, 6> rnd{};
    crypto::randomBytes(rnd.data(), rnd.size());
    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "q_%lld_%s",
                  static_cast<long long>(text::nowUnixSeconds()),
                  text::toHexLower(rnd.data(), rnd.size()).c_str());
    return buf;
}

bool QuarantineManager::readMetadata(const std::string& jsonPath, QuarantineEntry& out) const {
    std::ifstream ifs(std::filesystem::path(text::toWide(jsonPath)), std::ios::binary);
    if (!ifs.is_open()) return false;
    try {
        json j;
        ifs >> j;
        out.id = j.value("id", "");
        out.originalPath = j.value("originalPath", "");
        out.originalName = j.value("originalName", winpath::fileName(out.originalPath));
        out.vaultPath = vaultDir_ + "\\" + out.id + ".crv";
        out.sha256 = j.value("sha256", "");
        out.fileSize = j.value("fileSize", uint64_t{0});
        out.quarantinedAtUnix = j.value("quarantinedAtUnix", int64_t{0});
        out.riskScore = j.value("riskScore", 0);
        out.verdict = static_cast<Verdict>(j.value("verdict", static_cast<int>(Verdict::Suspicious)));
        out.classification = j.value("classification", "");
        out.reason = j.value("reason", "");
        out.evidences.clear();
        if (j.contains("evidences") && j["evidences"].is_array()) {
            for (const auto& ev : j["evidences"]) {
                out.evidences.push_back({
                    ev.value("ruleId", ""),
                    ev.value("category", ""),
                    ev.value("title", ""),
                    ev.value("detail", ""),
                    ev.value("weight", 0),
                    static_cast<SignalClass>(ev.value("signalClass", 1))
                });
            }
        }
        return !out.id.empty() && !out.originalPath.empty();
    } catch (const json::exception&) {
        return false;
    }
}

bool QuarantineManager::writeMetadata(const std::string& jsonPath, const QuarantineEntry& entry) const {
    json evArr = json::array();
    for (const auto& ev : entry.evidences) {
        evArr.push_back({
            {"ruleId", ev.ruleId}, {"category", ev.category},
            {"title", ev.title}, {"detail", ev.detail},
            {"weight", ev.weight}, {"signalClass", static_cast<int>(ev.signalClass)}
        });
    }
    json j = {
        {"id", entry.id},
        {"originalPath", entry.originalPath},
        {"originalName", entry.originalName},
        {"sha256", entry.sha256},
        {"fileSize", entry.fileSize},
        {"quarantinedAtUnix", entry.quarantinedAtUnix},
        {"riskScore", entry.riskScore},
        {"verdict", static_cast<int>(entry.verdict)},
        {"classification", entry.classification},
        {"reason", entry.reason},
        {"evidences", std::move(evArr)}
    };

    const std::wstring wFinal = text::toWide(jsonPath);
    const std::wstring wTmp = wFinal + L".tmp";
    {
        std::ofstream ofs(std::filesystem::path(wTmp), std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        ofs << j.dump(2);
        ofs.flush();
        if (!ofs.good()) return false;
    }
    return MoveFileExW(wTmp.c_str(), wFinal.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

void QuarantineManager::refresh() {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.clear();
    const std::filesystem::path dir(text::toWide(vaultDir_));
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        std::filesystem::create_directories(dir, ec);
        return;
    }
    for (const auto& it : std::filesystem::directory_iterator(dir, ec)) {
        if (!it.is_regular_file(ec)) continue;
        const std::string p = text::toUtf8(it.path().wstring());
        if (winpath::extensionLower(p) != ".json") continue;
        QuarantineEntry entry;
        if (readMetadata(p, entry) && winpath::fileExists(entry.vaultPath)) {
            entries_.push_back(std::move(entry));
        }
    }
    std::sort(entries_.begin(), entries_.end(), [](const QuarantineEntry& a, const QuarantineEntry& b) {
        return a.quarantinedAtUnix > b.quarantinedAtUnix;
    });
}

std::vector<QuarantineEntry> QuarantineManager::list() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_;
}

size_t QuarantineManager::count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}

uint64_t QuarantineManager::totalBytes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    uint64_t sum = 0;
    for (const auto& e : entries_) sum += e.fileSize;
    return sum;
}

OpResult QuarantineManager::isolateFile(const std::string& filePathUtf8, const std::string& reason) {
    AnalysisResult ar;
    ar.filePath = filePathUtf8;
    ar.fileName = winpath::fileName(filePathUtf8);
    ar.summary = reason;
    ar.classification = "Isolado manualmente";
    ar.verdict = Verdict::Suspicious;
    return isolate(ar);
}

OpResult QuarantineManager::isolate(const AnalysisResult& analysis) {
    if (analysis.filePath.empty()) return {false, {}, "Caminho vazio."};
    if (winpath::isInsideFolder(analysis.filePath, vaultDir_)) {
        return {false, {}, "Esse arquivo já está na quarentena."};
    }

    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(text::toWide(vaultDir_)), ec);

    const std::wstring wSrc = winpath::toExtended(analysis.filePath);
    HANDLE src = CreateFileW(
        wSrc.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (src == INVALID_HANDLE_VALUE) {
        return {false, {}, "Não foi possível abrir o arquivo (" + winpath::formatWinError(GetLastError()) + ")."};
    }

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(src, &li) || li.QuadPart < 0) {
        CloseHandle(src);
        return {false, {}, "Falha ao ler tamanho do arquivo."};
    }
    const uint64_t origSize = static_cast<uint64_t>(li.QuadPart);

    std::string sha = analysis.sha256;
    if (!text::isValidSha256Hex(sha)) crypto::sha256File(analysis.filePath, sha);

    const std::string id = generateId();
    const std::string vPath = vaultDir_ + "\\" + id + ".crv";
    const std::string jPath = vaultDir_ + "\\" + id + ".json";
    const std::wstring wTmp = text::toWide(vPath + ".tmp");
    const std::wstring wFinal = text::toWide(vPath);

    VaultHeader hdr{};
    std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
    hdr.version = 1;
    hdr.originalSize = origSize;
    if (!crypto::randomBytes(hdr.xorKey, sizeof(hdr.xorKey))) {
        CloseHandle(src);
        return {false, {}, "Falha ao gerar chave aleatória (CNG)."};
    }

    HANDLE dst = CreateFileW(wTmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (dst == INVALID_HANDLE_VALUE) {
        CloseHandle(src);
        return {false, {}, "Falha ao criar contêiner (" + winpath::formatWinError(GetLastError()) + ")."};
    }

    DWORD written = 0;
    bool ok = WriteFile(dst, &hdr, sizeof(hdr), &written, nullptr) && written == sizeof(hdr);
    std::string errMsg;
    std::vector<uint8_t> buf(kChunkBytes);
    uint64_t off = 0;

    while (ok) {
        DWORD got = 0;
        if (!ReadFile(src, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)) {
            ok = false;
            errMsg = "Erro ao ler arquivo (" + winpath::formatWinError(GetLastError()) + ").";
            break;
        }
        if (got == 0) break;
        applyXor(buf.data(), got, off, hdr.xorKey);
        DWORD put = 0;
        if (!WriteFile(dst, buf.data(), got, &put, nullptr) || put != got) {
            ok = false;
            errMsg = "Erro ao gravar na quarentena (" + winpath::formatWinError(GetLastError()) + ").";
            break;
        }
        off += got;
    }

    if (ok) FlushFileBuffers(dst);
    CloseHandle(dst);
    CloseHandle(src);

    if (!ok) {
        DeleteFileW(wTmp.c_str());
        return {false, {}, errMsg.empty() ? "Falha de gravação no cofre." : errMsg};
    }
    if (!MoveFileExW(wTmp.c_str(), wFinal.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wTmp.c_str());
        return {false, {}, "Falha ao finalizar contêiner .crv."};
    }

    QuarantineEntry entry{
        id,
        analysis.filePath,
        analysis.fileName.empty() ? winpath::fileName(analysis.filePath) : analysis.fileName,
        vPath,
        sha,
        origSize,
        text::nowUnixSeconds(),
        analysis.riskScore,
        analysis.verdict,
        analysis.classification.empty() ? verdictLongLabel(analysis.verdict) : analysis.classification,
        analysis.summary.empty() ? "Isolado pelo usuário" : analysis.summary,
        analysis.evidences
    };

    if (!writeMetadata(jPath, entry)) {
        DeleteFileW(wFinal.c_str());
        return {false, {}, "Falha ao gravar metadados JSON."};
    }

    DWORD delErr = 0;
    if (!deleteForce(wSrc, &delErr)) {
        // Roll back the vault copy if the live file is locked or requires elevation.
        DeleteFileW(wFinal.c_str());
        DeleteFileW(text::toWide(jPath).c_str());
        return {false, {}, "Arquivo em uso ou sem permissão para remover (" + winpath::formatWinError(delErr) + ")."};
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        entries_.insert(entries_.begin(), std::move(entry));
    }
    return {true, id, "Arquivo movido para a quarentena."};
}

OpResult QuarantineManager::restore(const std::string& id, bool overwriteExisting) {
    QuarantineEntry entry;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = std::find_if(entries_.begin(), entries_.end(), [&](const QuarantineEntry& e) { return e.id == id; });
        if (it == entries_.end()) return {false, {}, "Item não encontrado."};
        entry = *it;
    }

    const std::filesystem::path dstPath(text::toWide(entry.originalPath));
    std::error_code ec;
    if (!overwriteExisting && std::filesystem::exists(dstPath, ec)) {
        return {false, {}, "Já existe um arquivo em " + entry.originalPath};
    }
    if (dstPath.has_parent_path()) std::filesystem::create_directories(dstPath.parent_path(), ec);

    const std::wstring wVault = text::toWide(entry.vaultPath);
    HANDLE src = CreateFileW(wVault.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (src == INVALID_HANDLE_VALUE) {
        return {false, {}, "Contêiner .crv ausente ou bloqueado."};
    }

    VaultHeader hdr{};
    DWORD hRead = 0;
    if (!ReadFile(src, &hdr, sizeof(hdr), &hRead, nullptr) || hRead != sizeof(hdr) ||
        std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) != 0 || hdr.version != 1) {
        CloseHandle(src);
        return {false, {}, "Cabeçalho .crv inválido ou corrompido."};
    }

    const std::wstring wTmp = dstPath.wstring() + L".crivo_restore";
    HANDLE dst = CreateFileW(wTmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (dst == INVALID_HANDLE_VALUE) {
        CloseHandle(src);
        return {false, {}, "Sem permissão para recriar arquivo no destino."};
    }

    std::vector<uint8_t> buf(kChunkBytes);
    uint64_t off = 0;
    bool ok = true;
    while (off < hdr.originalSize) {
        const DWORD req = static_cast<DWORD>(std::min<uint64_t>(hdr.originalSize - off, buf.size()));
        DWORD got = 0;
        if (!ReadFile(src, buf.data(), req, &got, nullptr) || got == 0) { ok = false; break; }
        applyXor(buf.data(), got, off, hdr.xorKey);
        DWORD put = 0;
        if (!WriteFile(dst, buf.data(), got, &put, nullptr) || put != got) { ok = false; break; }
        off += got;
    }

    if (ok) FlushFileBuffers(dst);
    CloseHandle(dst);
    CloseHandle(src);

    if (!ok) {
        DeleteFileW(wTmp.c_str());
        return {false, {}, "Falha ao restaurar bytes do contêiner .crv."};
    }

    if (text::isValidSha256Hex(entry.sha256)) {
        std::string check;
        if (crypto::sha256File(text::toUtf8(wTmp), check) && check != entry.sha256) {
            DeleteFileW(wTmp.c_str());
            return {false, {}, "SHA-256 do arquivo restaurado não bate com o original."};
        }
    }

    const DWORD flags = MOVEFILE_WRITE_THROUGH | (overwriteExisting ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!MoveFileExW(wTmp.c_str(), dstPath.c_str(), flags)) {
        DeleteFileW(wTmp.c_str());
        return {false, {}, "Falha ao mover arquivo restaurado (" + winpath::formatWinError(GetLastError()) + ")."};
    }

    deleteForce(wVault);
    deleteForce(text::toWide(vaultDir_ + "\\" + entry.id + ".json"));

    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::erase_if(entries_, [&](const QuarantineEntry& e) { return e.id == id; });
    }
    return {true, id, "Restaurado com SHA-256 conferido."};
}

OpResult QuarantineManager::removePermanently(const std::string& id) {
    QuarantineEntry entry;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = std::find_if(entries_.begin(), entries_.end(), [&](const QuarantineEntry& e) { return e.id == id; });
        if (it == entries_.end()) return {false, {}, "Item não encontrado."};
        entry = *it;
    }

    DWORD err = 0;
    const std::wstring wVault = text::toWide(entry.vaultPath);
    const std::wstring wJson = text::toWide(vaultDir_ + "\\" + entry.id + ".json");
    const bool ok1 = !winpath::fileExists(entry.vaultPath) || deleteForce(wVault, &err);
    const bool ok2 = !winpath::fileExists(vaultDir_ + "\\" + entry.id + ".json") || deleteForce(wJson, &err);
    if (!ok1 || !ok2) {
        return {false, {}, "Erro ao excluir item (" + winpath::formatWinError(err) + ")."};
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::erase_if(entries_, [&](const QuarantineEntry& e) { return e.id == id; });
    }
    return {true, id, "Removido permanentemente."};
}

} // namespace crivo::quarantine
