// Dark-graphite visual tokens, typography loader and reusable ImDrawList telemetry widgets.
#pragma once

#include "core/Types.hpp"
#include <imgui.h>

#include <cstddef>

namespace crivo::ui {

struct Fonts {
    ImFont* regular = nullptr;
    ImFont* semibold = nullptr;
    ImFont* title = nullptr;
    ImFont* hero = nullptr;
    ImFont* metric = nullptr;
    ImFont* smallText = nullptr;
    ImFont* micro = nullptr;
    ImFont* mono = nullptr;
    ImFont* monoSmall = nullptr;
};

namespace palette {
inline constexpr ImVec4 BgMain        = ImVec4(0.047f, 0.055f, 0.067f, 1.00f); // #0C0E11
inline constexpr ImVec4 BgSidebar     = ImVec4(0.055f, 0.063f, 0.078f, 1.00f); // #0E1014
inline constexpr ImVec4 BgSurface     = ImVec4(0.075f, 0.086f, 0.106f, 1.00f); // #13161B
inline constexpr ImVec4 BgSurfaceTop  = ImVec4(0.090f, 0.104f, 0.129f, 1.00f); // #171A21
inline constexpr ImVec4 BgHover       = ImVec4(0.110f, 0.129f, 0.165f, 1.00f); // #1C212A
inline constexpr ImVec4 BgActive      = ImVec4(0.137f, 0.161f, 0.204f, 1.00f); // #232934
inline constexpr ImVec4 Border        = ImVec4(0.141f, 0.165f, 0.208f, 1.00f); // #242A35
inline constexpr ImVec4 BorderStrong  = ImVec4(0.204f, 0.235f, 0.294f, 1.00f); // #343C4B
inline constexpr ImVec4 TopSheen      = ImVec4(1.000f, 1.000f, 1.000f, 0.042f);

inline constexpr ImVec4 TextPrimary   = ImVec4(0.910f, 0.918f, 0.933f, 1.00f); // #E8EAEE
inline constexpr ImVec4 TextSecondary = ImVec4(0.553f, 0.592f, 0.639f, 1.00f); // #8D97A3
inline constexpr ImVec4 TextMuted     = ImVec4(0.388f, 0.424f, 0.475f, 1.00f); // #636C79

inline constexpr ImVec4 Green         = ImVec4(0.180f, 0.627f, 0.263f, 1.00f); // #2EA043
inline constexpr ImVec4 Amber         = ImVec4(0.839f, 0.612f, 0.137f, 1.00f); // #D69C23
inline constexpr ImVec4 AmberSoft     = ImVec4(0.753f, 0.588f, 0.251f, 1.00f);
inline constexpr ImVec4 Red           = ImVec4(0.855f, 0.212f, 0.200f, 1.00f); // #DA3633
inline constexpr ImVec4 Blue          = ImVec4(0.184f, 0.506f, 0.969f, 1.00f); // #2F81F7
inline constexpr ImVec4 BlueHover     = ImVec4(0.255f, 0.561f, 0.984f, 1.00f);
inline constexpr ImVec4 BlueActive    = ImVec4(0.145f, 0.431f, 0.855f, 1.00f);

inline ImU32 u32(const ImVec4& c, float alpha = -1.0f) {
    ImVec4 tmp = c;
    if (alpha >= 0.0f) tmp.w = alpha;
    return ImGui::ColorConvertFloat4ToU32(tmp);
}
} // namespace palette

enum class Icon : uint8_t {
    Overview = 0,
    Scanner,
    XRay,
    Processes,
    Persistence,
    Quarantine,
    Settings,
    Folder,
    Globe,
    Shield,
    Radar,
    Export
};

void applyTheme(float dpi);
void loadFonts(Fonts& out, float dpi);

ImVec4 verdictColor(Verdict v);
ImVec4 scoreColor(int score);
ImVec4 signatureColor(SignatureStatus s);
ImVec4 entropyColor(double entropy);

void decorateCard(float radius = 6.0f, const ImVec4* leftStripe = nullptr, float stripeW = 3.0f);
void drawBadge(const char* text, const ImVec4& accent, float dpi, float fillAlpha = 0.14f);
void drawVerdictBadge(Verdict v, float dpi);
void drawScoreBar(int score, float width, float height);
void drawEntropyBar(double entropy, float width, float height);

// Draws a crisp 240-degree circular arc gauge for the Raio-X header.
void drawRiskGauge(int score, float diameter, float dpi, const Fonts& fonts);

// Draws a 128-bin file entropy heatmap bar with threshold guide at 7.2.
void drawEntropySpectrum(const float* bins, size_t count, float width, float height, float dpi, const Fonts& fonts);

// Draws a smooth dark area sparkline for live scanner files/sec telemetry.
void drawSparkline(const float* samples, size_t count, float width, float height, const ImVec4& color, float dpi);

// Draws a compact multi-segment ratio bar (e.g. Clean / Tools / Suspicious / Threats).
struct BarSegment { float value; ImVec4 color; };
void drawSegmentedBar(const BarSegment* segments, size_t count, float width, float height);

bool toggleSwitch(const char* id, bool* value, float dpi);
bool primaryButton(const char* label, const ImVec2& size = ImVec2(0, 0));
bool secondaryButton(const char* label, const ImVec2& size = ImVec2(0, 0));
bool dangerButton(const char* label, const ImVec2& size = ImVec2(0, 0));
bool chipButton(const char* label, bool selected, const ImVec4& accent, float height);

void drawIcon(ImDrawList* dl, Icon kind, const ImVec2& center, float size, ImU32 color, float thickness = 1.35f);
void sectionHeading(const char* text, const Fonts& fonts);
void hairlineRule(float verticalMargin = 7.0f);

} // namespace crivo::ui
