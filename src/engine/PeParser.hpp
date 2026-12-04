// Bounds-checked PE32/PE32+ parser extracting headers, sections, entropy and IAT/delay-load imports.
#pragma once

#include "core/Types.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace crivo::engine {

bool hasPeMagic(const uint8_t* data, size_t size) noexcept;
bool rvaToFileOffset(uint32_t rva, const PeInfo& pe, size_t bufferSize, uint64_t& outOffset) noexcept;
ApiCategory classifyApiImport(std::string_view functionName);
PeInfo parsePe(const uint8_t* data, size_t bufferSize, uint64_t totalFileSize);

} // namespace crivo::engine
