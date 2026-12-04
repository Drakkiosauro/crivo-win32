// In-memory inspection of ZIP archives (via miniz) and MSI installers with zip-bomb limits.
#pragma once

#include "core/Types.hpp"
#include "engine/RuleSet.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace crivo::engine {

bool hasZipMagic(const uint8_t* data, size_t size) noexcept;
bool hasOleMsiMagic(const uint8_t* data, size_t size) noexcept;

// Extracts high-risk members strictly in memory; never drops archive contents to disk.
ArchiveInfo inspectArchiveBuffer(
    const uint8_t* data,
    size_t size,
    const std::string& extensionLower,
    const RuleSet* rules,
    Sensitivity sensitivity);

} // namespace crivo::engine
