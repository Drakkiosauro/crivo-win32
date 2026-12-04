// On-demand SHA-256 hash lookups via WinHTTP (MalwareBazaar and VirusTotal v3). Never uploads files.
#pragma once

#include "core/Types.hpp"
#include <string>

namespace crivo::net {

OnlineLookupResult queryMalwareBazaar(const std::string& sha256, const std::string& optionalAuthKey = {});
OnlineLookupResult queryVirusTotal(const std::string& sha256, const std::string& apiKey);

} // namespace crivo::net
