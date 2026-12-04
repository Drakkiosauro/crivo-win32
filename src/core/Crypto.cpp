// Windows CNG cryptographic primitives and file byte readers.
#include "core/Crypto.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cmath>

namespace crivo::crypto {

namespace {

constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

struct Sha256Provider {
    BCRYPT_ALG_HANDLE alg = nullptr;
    DWORD objectSize = 0;
    DWORD digestSize = 0;

    Sha256Provider() {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
            alg = nullptr;
            return;
        }
        DWORD cb = 0;
        const bool okObj = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(DWORD), &cb, 0) == 0;
        const bool okLen = BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&digestSize), sizeof(DWORD), &cb, 0) == 0;
        if (!okObj || !okLen || digestSize != 32) {
            BCryptCloseAlgorithmProvider(alg, 0);
            alg = nullptr;
            objectSize = 0;
            digestSize = 0;
        }
    }

    ~Sha256Provider() {
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }

    bool valid() const noexcept { return alg != nullptr && objectSize > 0; }
};

const Sha256Provider& shaProvider() {
    static const Sha256Provider instance;
    return instance;
}

} // namespace

FileMeta readFileMeta(const std::string& pathUtf8) {
    FileMeta meta;
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(winpath::toExtended(pathUtf8).c_str(), GetFileExInfoStandard, &data)) {
        meta.error = winpath::formatWinError(GetLastError());
        return meta;
    }
    if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        meta.error = "O caminho é uma pasta";
        return meta;
    }
    meta.exists = true;
    meta.attributes = data.dwFileAttributes;
    meta.fileSize = (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
    meta.lastWriteTime = (static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime;
    return meta;
}

bool sha256File(const std::string& pathUtf8, std::string& outHex, std::string* outError) {
    outHex.clear();
    const auto& prov = shaProvider();
    if (!prov.valid()) {
        if (outError) *outError = "Provedor CNG SHA-256 indisponível";
        return false;
    }

    HANDLE file = CreateFileW(
        winpath::toExtended(pathUtf8).c_str(),
        GENERIC_READ,
        kShareAll,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (outError) *outError = winpath::formatWinError(GetLastError());
        return false;
    }

    std::vector<uint8_t> hashObj(prov.objectSize);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(prov.alg, &hash, hashObj.data(), prov.objectSize, nullptr, 0, 0) != 0) {
        CloseHandle(file);
        if (outError) *outError = "BCryptCreateHash falhou";
        return false;
    }

    std::vector<uint8_t> chunk(256u * 1024u);
    DWORD bytesRead = 0;
    bool ok = true;
    while (ReadFile(file, chunk.data(), static_cast<DWORD>(chunk.size()), &bytesRead, nullptr)) {
        if (bytesRead == 0) break;
        if (BCryptHashData(hash, chunk.data(), bytesRead, 0) != 0) {
            ok = false;
            if (outError) *outError = "BCryptHashData falhou";
            break;
        }
    }

    if (ok && bytesRead != 0) {
        const DWORD err = GetLastError();
        if (err != ERROR_SUCCESS && err != ERROR_HANDLE_EOF) {
            ok = false;
            if (outError) *outError = winpath::formatWinError(err);
        }
    }

    std::array<uint8_t, 32> digest{};
    if (ok && BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        ok = false;
        if (outError) *outError = "BCryptFinishHash falhou";
    }

    BCryptDestroyHash(hash);
    CloseHandle(file);

    if (ok) outHex = text::toHexLower(digest.data(), digest.size());
    return ok;
}

bool sha256Buffer(const uint8_t* data, size_t size, std::string& outHex) {
    outHex.clear();
    const auto& prov = shaProvider();
    if (!prov.valid()) return false;

    std::vector<uint8_t> hashObj(prov.objectSize);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(prov.alg, &hash, hashObj.data(), prov.objectSize, nullptr, 0, 0) != 0) {
        return false;
    }

    bool ok = true;
    if (data && size > 0) {
        constexpr size_t kStep = 64u * 1024u * 1024u;
        for (size_t off = 0; off < size; off += kStep) {
            const size_t n = std::min(kStep, size - off);
            if (BCryptHashData(hash, const_cast<PUCHAR>(data + off), static_cast<ULONG>(n), 0) != 0) {
                ok = false;
                break;
            }
        }
    }

    std::array<uint8_t, 32> digest{};
    if (ok && BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
        ok = false;
    }
    BCryptDestroyHash(hash);

    if (ok) outHex = text::toHexLower(digest.data(), digest.size());
    return ok;
}

bool randomBytes(uint8_t* out, size_t size) {
    if (!out || size == 0) return false;
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool readFileUpTo(
    const std::string& pathUtf8,
    size_t maxBytes,
    std::vector<uint8_t>& outBuffer,
    uint64_t* outTotalSize,
    bool* outTruncated,
    std::string* outError) {
    outBuffer.clear();
    if (outTotalSize) *outTotalSize = 0;
    if (outTruncated) *outTruncated = false;

    HANDLE file = CreateFileW(
        winpath::toExtended(pathUtf8).c_str(),
        GENERIC_READ,
        kShareAll,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (outError) *outError = winpath::formatWinError(GetLastError());
        return false;
    }

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(file, &li) || li.QuadPart < 0) {
        if (outError) *outError = winpath::formatWinError(GetLastError());
        CloseHandle(file);
        return false;
    }

    const uint64_t total = static_cast<uint64_t>(li.QuadPart);
    const bool truncated = total > maxBytes;
    if (outTotalSize) *outTotalSize = total;
    if (outTruncated) *outTruncated = truncated;

    const size_t target = truncated ? maxBytes : static_cast<size_t>(total);
    outBuffer.resize(target);

    size_t filled = 0;
    while (filled < target) {
        const DWORD req = static_cast<DWORD>(std::min<size_t>(target - filled, 16u * 1024u * 1024u));
        DWORD got = 0;
        if (!ReadFile(file, outBuffer.data() + filled, req, &got, nullptr)) {
            if (outError) *outError = winpath::formatWinError(GetLastError());
            CloseHandle(file);
            outBuffer.clear();
            return false;
        }
        if (got == 0) break;
        filled += got;
    }

    outBuffer.resize(filled);
    CloseHandle(file);
    return true;
}

double shannonEntropy(const uint8_t* data, size_t size) noexcept {
    if (!data || size == 0) return 0.0;
    std::array<uint64_t, 256> freq{};
    for (size_t i = 0; i < size; ++i) {
        ++freq[data[i]];
    }
    const double inv = 1.0 / static_cast<double>(size);
    double h = 0.0;
    for (uint64_t c : freq) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) * inv;
        h -= p * std::log2(p);
    }
    return std::clamp(h, 0.0, 8.0);
}

std::array<float, kEntropyProfileBins> entropyProfile(const uint8_t* data, size_t size) noexcept {
    std::array<float, kEntropyProfileBins> bins{};
    if (!data || size == 0) return bins;
    if (size < kEntropyProfileBins) {
        const float h = static_cast<float>(shannonEntropy(data, size));
        bins.fill(h);
        return bins;
    }
    for (size_t i = 0; i < kEntropyProfileBins; ++i) {
        const size_t start = (i * size) / kEntropyProfileBins;
        const size_t end = ((i + 1) * size) / kEntropyProfileBins;
        const size_t len = (end > start) ? (end - start) : 1;
        // Cap per-bin sample to 64 KB so huge files compute the heatmap in <2 ms.
        bins[i] = static_cast<float>(shannonEntropy(data + start, std::min<size_t>(len, 65536)));
    }
    return bins;
}

} // namespace crivo::crypto
