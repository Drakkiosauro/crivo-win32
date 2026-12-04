// Reads NTFS :Zone.Identifier (Mark-of-the-Web) streams to determine file download origin.
#pragma once

#include "core/Types.hpp"
#include <string>

namespace crivo::zone {

ZoneInfo readZoneIdentifier(const std::string& filePathUtf8);

} // namespace crivo::zone
