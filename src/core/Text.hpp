// UTF-8/UTF-16 conversion, ASCII normalization, display formatters and split-literal joiner.
#pragma once

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace crivo::text {

std::wstring toWide(std::string_view utf8);
std::string toUtf8(std::wstring_view wide);

std::string toLowerAscii(std::string_view input);
std::string trim(std::string_view input);
std::string clipMiddle(std::string_view input, size_t maxChars);
std::string clipEnd(std::string_view input, size_t maxChars);
std::string joinPreview(const std::vector<std::string>& items, size_t maxItems = 6);

std::string formatBytes(uint64_t bytes);
std::string formatUnixTime(int64_t unixSeconds);
std::string formatPeTime(uint32_t timeDateStamp);
std::string formatDuration(double seconds);
std::string toHexLower(const uint8_t* data, size_t length);

int64_t nowUnixSeconds();
bool isValidSha256Hex(std::string_view value);

// Joins pattern fragments at runtime so Crivo's own binary never embeds raw IOC signatures.
std::string joinParts(std::initializer_list<const char*> parts);

} // namespace crivo::text
