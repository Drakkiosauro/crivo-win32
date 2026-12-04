// Windows CNG SHA-256 hashing, CSPRNG bytes, safe shared file reads and Shannon entropy.
#pragma once

#include "core/Types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace crivo::crypto {

struct FileMeta {
    bool exists = false;
    uint64_t fileSize = 0;
    uint64_t lastWriteTime = 0;
    uint32_t attributes = 0;
    std::string error;
};

FileMeta readFileMeta(const std::string& pathUtf8);
bool sha256File(const std::string& pathUtf8, std::string& outHex, std::string* outError = nullptr);
bool sha256Buffer(const uint8_t* data, size_t size, std::string& outHex);
bool randomBytes(uint8_t* out, size_t size);

bool readFileUpTo(
    const std::string& pathUtf8,
    size_t maxBytes,
    std::vector<uint8_t>& outBuffer,
    uint64_t* outTotalSize = nullptr,
    bool* outTruncated = nullptr,
    std::string* outError = nullptr);

double shannonEntropy(const uint8_t* data, size_t size) noexcept;

// Computes entropy across kEntropyProfileBins equal slices for the Raio-X heatmap strip.
std::array<float, kEntropyProfileBins> entropyProfile(const uint8_t* data, size_t size) noexcept;

} // namespace crivo::crypto
