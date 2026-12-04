// Authenticode signature verification using WinVerifyTrust and Windows catalog fallback.
#pragma once

#include "core/Types.hpp"
#include <string>

namespace crivo::trust {

SignatureInfo verifyAuthenticode(const std::string& filePathUtf8);
bool isTrustedPublisher(const std::string& signerName);

} // namespace crivo::trust
