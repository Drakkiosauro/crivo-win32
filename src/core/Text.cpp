// String encoding and formatting helpers shared across Crivo.
#include "core/Text.hpp"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>

namespace crivo::text {

std::wstring toWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
    return out;
}

std::string toUtf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    const int len = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::string toLowerAscii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char ch : input) {
        out.push_back((ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : static_cast<char>(ch));
    }
    return out;
}

std::string trim(std::string_view input) {
    size_t start = 0;
    while (start < input.size() && (input[start] == ' ' || input[start] == '\t' || input[start] == '\r' || input[start] == '\n')) {
        ++start;
    }
    size_t end = input.size();
    while (end > start && (input[end - 1] == ' ' || input[end - 1] == '\t' || input[end - 1] == '\r' || input[end - 1] == '\n')) {
        --end;
    }
    return std::string(input.substr(start, end - start));
}

std::string clipMiddle(std::string_view input, size_t maxChars) {
    if (input.size() <= maxChars || maxChars < 12) return std::string(input);
    const size_t head = (maxChars - 3) / 3;
    const size_t tail = maxChars - 3 - head;
    std::string out;
    out.reserve(maxChars);
    out.append(input.substr(0, head));
    out.append("...");
    out.append(input.substr(input.size() - tail));
    return out;
}

std::string clipEnd(std::string_view input, size_t maxChars) {
    if (input.size() <= maxChars || maxChars < 4) return std::string(input);
    return std::string(input.substr(0, maxChars - 3)) + "...";
}

std::string joinPreview(const std::vector<std::string>& items, size_t maxItems) {
    std::string out;
    const size_t count = std::min(items.size(), maxItems);
    for (size_t i = 0; i < count; ++i) {
        if (i > 0) out += ", ";
        out += items[i];
    }
    if (items.size() > maxItems) {
        out += " (+" + std::to_string(items.size() - maxItems) + ")";
    }
    return out;
}

std::string formatBytes(uint64_t bytes) {
    static constexpr const char* kUnits[] = { "B", "KB", "MB", "GB", "TB" };
    double value = static_cast<double>(bytes);
    size_t unit = 0;
    while (value >= 1024.0 && unit + 1 < std::size(kUnits)) {
        value /= 1024.0;
        ++unit;
    }
    char buf[64]{};
    if (unit == 0) {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f %s", value, kUnits[unit]);
    }
    return buf;
}

std::string formatUnixTime(int64_t unixSeconds) {
    if (unixSeconds <= 0) return "-";
    const std::time_t raw = static_cast<std::time_t>(unixSeconds);
    std::tm localTm{};
    if (localtime_s(&localTm, &raw) != 0) return "-";
    char buf[64]{};
    std::strftime(buf, sizeof(buf), "%d/%m/%Y %H:%M:%S", &localTm);
    return buf;
}

std::string formatPeTime(uint32_t timeDateStamp) {
    if (timeDateStamp == 0) return "Zerado (0x0)";
    const std::time_t raw = static_cast<std::time_t>(timeDateStamp);
    std::tm utcTm{};
    if (gmtime_s(&utcTm, &raw) != 0) return "Inválido";
    char buf[64]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M UTC", &utcTm);
    return buf;
}

std::string formatDuration(double seconds) {
    if (seconds < 0.0) seconds = 0.0;
    char buf[64]{};
    if (seconds < 60.0) {
        std::snprintf(buf, sizeof(buf), "%.1fs", seconds);
    } else if (seconds < 3600.0) {
        const int total = static_cast<int>(seconds);
        std::snprintf(buf, sizeof(buf), "%dm %02ds", total / 60, total % 60);
    } else {
        const int total = static_cast<int>(seconds);
        std::snprintf(buf, sizeof(buf), "%dh %02dm %02ds", total / 3600, (total % 3600) / 60, total % 60);
    }
    return buf;
}

std::string toHexLower(const uint8_t* data, size_t length) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(length * 2, '0');
    for (size_t i = 0; i < length; ++i) {
        out[i * 2]     = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

int64_t nowUnixSeconds() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

bool isValidSha256Hex(std::string_view value) {
    if (value.size() != 64) return false;
    for (char c : value) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

std::string joinParts(std::initializer_list<const char*> parts) {
    std::string out;
    for (const char* part : parts) {
        if (part) out.append(part);
    }
    return out;
}

} // namespace crivo::text
