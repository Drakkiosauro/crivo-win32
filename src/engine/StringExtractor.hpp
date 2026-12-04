// Extracts ASCII and UTF-16LE strings and matches stealer, dropper and evasion IOCs.
#pragma once

#include "core/Types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace crivo::engine {

StringAnalysis extractStringsAndIocs(
    const uint8_t* data,
    size_t bufferSize,
    bool isScriptFile,
    bool wasTruncated,
    const std::vector<std::string>* extraUtf16Strings = nullptr);

} // namespace crivo::engine
