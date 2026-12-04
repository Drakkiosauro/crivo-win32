// Parses .NET CLR BSJB metadata (#Strings and #US UTF-16LE user strings) inside PE binaries.
#pragma once

#include "core/Types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace crivo::engine {

// Fills DotNetInfo and appends decoded #US user strings into outDecodedUserStrings for IOC matching.
DotNetInfo inspectDotNetMetadata(
    const uint8_t* data,
    size_t bufferSize,
    const PeInfo& pe,
    std::vector<std::string>& outDecodedUserStrings);

} // namespace crivo::engine
