// Theme configuration, font atlas setup and custom precision vector widgets.
#include "ui/Theme.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <string>

namespace crivo::ui {

namespace {

constexpr float kPi = 3.14159265358979323846f;

std::string firstExistingFont(std::initializer_list<const char*> candidates) {
    std::error_code ec;
    for (const char* path : candidates) {
        if (path && std::filesystem::exists(path, ec)) return path;
    }
    return {};
}

const ImWchar* latinGlyphRanges() {
    static const ImWchar kRanges[] = {
        0x0020, 0x00FF,
        0x2010, 0x2027,
        0x2190, 0x2193,
        0
    };
    return kRanges;
}

} // namespace

void applyTheme(float dpi) {
    ImGuiStyle s;
    s.Alpha = 1.0f;
    s.DisabledAlpha = 0.42f;
    s.WindowPadding = ImVec2(16, 16);
    s.WindowRounding = 0.0f;
    s.WindowBorderSize = 0.0f;
    s.ChildRounding = 6.0f;
    s.ChildBorderSize = 1.0f;
    s.PopupRounding = 6.0f;
    s.PopupBorderSize = 1.0f;
    s.FramePadding = ImVec2(10, 6);
    s.FrameRounding = 4.0f;
    s.FrameBorderSize = 1.0f;
    s.ItemSpacing = ImVec2(8, 8);
    s.ItemInnerSpacing = ImVec2(6, 4);
    s.CellPadding = ImVec2(10, 7);
    s.ScrollbarSize = 9.0f;
    s.ScrollbarRounding = 4.0f;
    s.GrabMinSize = 10.0f;
    s.GrabRounding = 3.0f;
    s.TabRounding = 4.0f;
    s.TabBarBorderSize = 1.0f;
    s.AntiAliasedLines = true;
    s.AntiAliasedFill = true;

    ImVec4* c = s.Colors;
    c[ImGuiCol_Text]                 = palette::TextPrimary;
    c[ImGuiCol_TextDisabled]         = palette::TextMuted;
    c[ImGuiCol_WindowBg]             = palette::BgMain;
    c[ImGuiCol_ChildBg]              = palette::BgSurface;
    c[ImGuiCol_PopupBg]              = palette::BgSurfaceTop;
    c[ImGuiCol_Border]               = palette::Border;
    c[ImGuiCol_BorderShadow]         = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg]              = ImVec4(0.051f, 0.059f, 0.075f, 1.0f);
    c[ImGuiCol_FrameBgHovered]       = palette::BgHover;
    c[ImGuiCol_FrameBgActive]        = palette::BgActive;
    c[ImGuiCol_TitleBg]              = palette::BgSidebar;
    c[ImGuiCol_TitleBgActive]        = palette::BgSidebar;
    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.047f, 0.055f, 0.067f, 0.25f);
    c[ImGuiCol_ScrollbarGrab]        = ImVec4(0.20f, 0.23f, 0.29f, 0.90f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.28f, 0.32f, 0.40f, 1.0f);
    c[ImGuiCol_ScrollbarGrabActive]  = ImVec4(0.36f, 0.41f, 0.50f, 1.0f);
    c[ImGuiCol_CheckMark]            = palette::Blue;
    c[ImGuiCol_SliderGrab]           = palette::Blue;
    c[ImGuiCol_SliderGrabActive]     = palette::BlueHover;
    c[ImGuiCol_Button]               = palette::BgHover;
    c[ImGuiCol_ButtonHovered]        = palette::BgActive;
    c[ImGuiCol_ButtonActive]         = ImVec4(0.17f, 0.20f, 0.25f, 1.0f);
    c[ImGuiCol_Header]               = ImVec4(0.184f, 0.506f, 0.969f, 0.14f);
    c[ImGuiCol_HeaderHovered]        = palette::BgHover;
    c[ImGuiCol_HeaderActive]         = palette::BgActive;
    c[ImGuiCol_Separator]            = palette::Border;
    c[ImGuiCol_Tab]                  = palette::BgMain;
    c[ImGuiCol_TabHovered]           = palette::BgHover;
    c[ImGuiCol_TabSelected]          = palette::BgSurfaceTop;
    c[ImGuiCol_TabSelectedOverline]  = palette::Blue;
    c[ImGuiCol_TabDimmed]            = palette::BgMain;
    c[ImGuiCol_TabDimmedSelected]    = palette::BgSurface;
    c[ImGuiCol_TableHeaderBg]        = ImVec4(0.063f, 0.075f, 0.094f, 1.0f);
    c[ImGuiCol_TableBorderStrong]    = palette::Border;
    c[ImGuiCol_TableBorderLight]     = ImVec4(0.118f, 0.137f, 0.173f, 1.0f);
    c[ImGuiCol_TableRowBg]           = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(1.0f, 1.0f, 1.0f, 0.015f);
    c[ImGuiCol_TextSelectedBg]       = ImVec4(0.184f, 0.506f, 0.969f, 0.28f);
    c[ImGuiCol_NavCursor]            = palette::Blue;
    c[ImGuiCol_ModalWindowDimBg]     = ImVec4(0.015f, 0.020f, 0.028f, 0.72f);

    s.ScaleAllSizes(dpi);
    s.ChildBorderSize = 1.0f;
    s.FrameBorderSize = 1.0f;
    s.PopupBorderSize = 1.0f;
    s.TabBarBorderSize = 1.0f;
    ImGui::GetStyle() = s;
}

void loadFonts(Fonts& out, float dpi) {
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->Clear();

    const ImWchar* ranges = latinGlyphRanges();
    const std::string regPath = firstExistingFont({
        "C:\\Windows\\Fonts\\Inter-Regular.ttf",
        "C:\\Windows\\Fonts\\segoeui.ttf",
        "C:\\Windows\\Fonts\\arial.ttf"
    });
    const std::string semiPath = firstExistingFont({
        "C:\\Windows\\Fonts\\Inter-SemiBold.ttf",
        "C:\\Windows\\Fonts\\seguisb.ttf",
        "C:\\Windows\\Fonts\\segoeuib.ttf",
        "C:\\Windows\\Fonts\\segoeui.ttf"
    });
    const std::string monoPath = firstExistingFont({
        "C:\\Windows\\Fonts\\JetBrainsMono-Regular.ttf",
        "C:\\Windows\\Fonts\\CascadiaMono.ttf",
        "C:\\Windows\\Fonts\\consola.ttf"
    });

    ImFontConfig cfg;
    cfg.OversampleH = 2;
    cfg.OversampleV = 2;
    cfg.PixelSnapH = true;

    auto load = [&](const std::string& path, float px) -> ImFont* {
        const float sz = std::round(px * dpi);
        if (!path.empty()) {
            if (ImFont* f = io.Fonts->AddFontFromFileTTF(path.c_str(), sz, &cfg, ranges)) return f;
        }
        return io.Fonts->AddFontDefault();
    };

    out.regular   = load(regPath,  14.8f);
    out.semibold  = load(semiPath, 14.8f);
    out.title     = load(semiPath, 21.0f);
    out.hero      = load(semiPath, 24.0f);
    out.metric    = load(semiPath, 27.0f);
    out.smallText = load(regPath,  12.8f);
    out.micro     = load(semiPath, 11.2f);
    out.mono      = load(monoPath, 13.2f);
    out.monoSmall = load(monoPath, 12.1f);

    io.FontDefault = out.regular;
    io.Fonts->Build();
}

ImVec4 verdictColor(Verdict v) {
    switch (v) {
        case Verdict::Clean:
        case Verdict::Whitelisted:     return palette::Green;
        case Verdict::ToolInfo:        return palette::AmberSoft;
        case Verdict::Suspicious:      return palette::Amber;
        case Verdict::ConfirmedThreat: return palette::Red;
        case Verdict::Error:           return palette::TextSecondary;
    }
    return palette::TextSecondary;
}

ImVec4 scoreColor(int score) {
    if (score >= 75) return palette::Red;
    if (score >= 50) return palette::Amber;
    if (score >= 20) return palette::AmberSoft;
    return palette::Green;
}

ImVec4 signatureColor(SignatureStatus s) {
    switch (s) {
        case SignatureStatus::ValidTrustedVendor:
        case SignatureStatus::ValidOther:             return palette::Green;
        case SignatureStatus::InvalidTampered:        return palette::Red;
        case SignatureStatus::ExpiredOrUntrustedRoot: return palette::Amber;
        default:                                      return palette::TextSecondary;
    }
}

ImVec4 entropyColor(double e) {
    if (e >= 7.2) return palette::Amber;
    if (e >= 6.5) return ImVec4(0.66f, 0.56f, 0.30f, 1.0f);
    return ImVec4(0.34f, 0.45f, 0.62f, 1.0f);
}

void decorateCard(float radius, const ImVec4* leftStripe, float stripeW) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p0 = ImGui::GetWindowPos();
    const ImVec2 sz = ImGui::GetWindowSize();
    const ImVec2 p1(p0.x + sz.x, p0.y + sz.y);

    // Subtle vertical surface lift and 1px machined top inner edge.
    dl->AddRectFilledMultiColor(
        ImVec2(p0.x + 1, p0.y + 1),
        ImVec2(p1.x - 1, p0.y + std::min(sz.y * 0.45f, 52.0f)),
        palette::u32(palette::TopSheen, 0.032f),
        palette::u32(palette::TopSheen, 0.032f),
        palette::u32(palette::TopSheen, 0.0f),
        palette::u32(palette::TopSheen, 0.0f));
    dl->AddLine(
        ImVec2(p0.x + radius, p0.y + 1.0f),
        ImVec2(p1.x - radius, p0.y + 1.0f),
        palette::u32(palette::TopSheen),
        1.0f);

    if (leftStripe) {
        const float insetY = std::max(radius * 0.85f, 4.0f);
        dl->AddRectFilled(
            ImVec2(p0.x + 1.0f, p0.y + insetY),
            ImVec2(p0.x + 1.0f + stripeW, p1.y - insetY),
            palette::u32(*leftStripe),
            stripeW * 0.5f);
    }
}

void drawBadge(const char* text, const ImVec4& accent, float dpi, float fillAlpha) {
    const float px = std::round(7.5f * dpi);
    const float py = std::round(2.5f * dpi);
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 sz(ts.x + px * 2.0f, ts.y + py * 2.0f);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(pos, ImVec2(pos.x + sz.x, pos.y + sz.y), palette::u32(accent, fillAlpha), 4.0f);
    dl->AddRect(pos, ImVec2(pos.x + sz.x, pos.y + sz.y), palette::u32(accent, 0.42f), 4.0f, 0, 1.0f);
    dl->AddText(ImVec2(pos.x + px, pos.y + py), palette::u32(accent), text);
    ImGui::Dummy(sz);
}

void drawVerdictBadge(Verdict v, float dpi) {
    const float fill = (v == Verdict::ConfirmedThreat) ? 0.19f : 0.13f;
    drawBadge(verdictLabel(v), verdictColor(v), dpi, fill);
}

void drawScoreBar(int score, float width, float height) {
    const int s = std::clamp(score, 0, 100);
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + width, p0.y + height);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, p1, palette::u32(palette::BgMain), 3.0f);
    if (s > 0) {
        dl->AddRectFilled(p0, ImVec2(p0.x + width * (s / 100.0f), p1.y), palette::u32(scoreColor(s)), 3.0f);
    }
    for (float tick : {0.20f, 0.50f, 0.75f}) {
        const float x = std::round(p0.x + width * tick);
        dl->AddLine(ImVec2(x, p0.y), ImVec2(x, p1.y), palette::u32(palette::BgSurface, 0.9f), 1.0f);
    }
    dl->AddRect(p0, p1, palette::u32(palette::Border), 3.0f, 0, 1.0f);
    ImGui::Dummy(ImVec2(width, height));
}

void drawEntropyBar(double entropy, float width, float height) {
    const float f = static_cast<float>(std::clamp(entropy / 8.0, 0.0, 1.0));
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + width, p0.y + height);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, p1, palette::u32(palette::BgMain), 2.5f);
    if (f > 0.005f) {
        dl->AddRectFilled(p0, ImVec2(p0.x + width * f, p1.y), palette::u32(entropyColor(entropy)), 2.5f);
    }
    const float marker = std::round(p0.x + width * (7.2f / 8.0f));
    dl->AddLine(ImVec2(marker, p0.y), ImVec2(marker, p1.y), palette::u32(palette::TextMuted, 0.65f), 1.0f);
    dl->AddRect(p0, p1, palette::u32(palette::Border), 2.5f, 0, 1.0f);
    ImGui::Dummy(ImVec2(width, height));
}

void drawRiskGauge(int score, float diameter, float dpi, const Fonts& fonts) {
    const int s = std::clamp(score, 0, 100);
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 center(pos.x + diameter * 0.5f, pos.y + diameter * 0.52f);
    const float radius = diameter * 0.41f;
    const float stroke = std::max(5.0f, 6.5f * dpi);

    // 240-degree sweep centered upwards (from 150 deg to 390 deg).
    const float startRad = (150.0f * kPi) / 180.0f;
    const float sweepRad = (240.0f * kPi) / 180.0f;

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PathArcTo(center, radius, startRad, startRad + sweepRad, 44);
    dl->PathStroke(palette::u32(palette::BgActive), 0, stroke);

    // Subtle zone notches at 20, 50 and 75.
    for (float mark : {0.20f, 0.50f, 0.75f}) {
        const float a = startRad + sweepRad * mark;
        const ImVec2 a0(center.x + std::cos(a) * (radius - stroke * 0.65f), center.y + std::sin(a) * (radius - stroke * 0.65f));
        const ImVec2 a1(center.x + std::cos(a) * (radius + stroke * 0.65f), center.y + std::sin(a) * (radius + stroke * 0.65f));
        dl->AddLine(a0, a1, palette::u32(palette::BgSurface), 1.6f);
    }

    const ImVec4 col = scoreColor(s);
    if (s > 0) {
        const float fillEnd = startRad + sweepRad * (static_cast<float>(s) / 100.0f);
        dl->PathArcTo(center, radius, startRad, fillEnd, std::max(6, s / 2));
        dl->PathStroke(palette::u32(col), 0, stroke);
    }

    char numBuf[16]{};
    std::snprintf(numBuf, sizeof(numBuf), "%d", s);
    ImGui::PushFont(fonts.metric);
    const ImVec2 ns = ImGui::CalcTextSize(numBuf);
    dl->AddText(fonts.metric, fonts.metric->FontSize,
                ImVec2(center.x - ns.x * 0.5f, center.y - ns.y * 0.62f),
                palette::u32(col), numBuf);
    ImGui::PopFont();

    ImGui::PushFont(fonts.micro);
    const char* sub = "DE 100";
    const ImVec2 ss = ImGui::CalcTextSize(sub);
    dl->AddText(fonts.micro, fonts.micro->FontSize,
                ImVec2(center.x - ss.x * 0.5f, center.y + ns.y * 0.25f),
                palette::u32(palette::TextMuted), sub);
    ImGui::PopFont();

    ImGui::Dummy(ImVec2(diameter, diameter * 0.88f));
}

void drawEntropySpectrum(const float* bins, size_t count, float width, float height, float dpi, const Fonts& fonts) {
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + width, p0.y + height);
    ImDrawList* dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(p0, p1, palette::u32(palette::BgMain), 4.0f);

    // Threshold line at 7.2 / 8.0 bits per byte.
    const float yThresh = p1.y - height * (7.2f / 8.0f);
    dl->AddLine(ImVec2(p0.x + 1, yThresh), ImVec2(p1.x - 1, yThresh), palette::u32(palette::Amber, 0.35f), 1.0f);

    if (bins && count > 0) {
        const float step = width / static_cast<float>(count);
        for (size_t i = 0; i < count; ++i) {
            const float v = std::clamp(bins[i], 0.0f, 8.0f);
            const float bh = (v / 8.0f) * (height - 4.0f);
            const float x0 = p0.x + i * step;
            const float x1 = std::max(x0 + 1.0f, x0 + step - 0.7f);
            const ImVec4 c = entropyColor(v);
            dl->AddRectFilled(ImVec2(x0, p1.y - 2.0f - bh), ImVec2(x1, p1.y - 2.0f), palette::u32(c, 0.88f), 1.0f);
        }
    }

    ImGui::PushFont(fonts.monoSmall);
    dl->AddText(ImVec2(p0.x + 6.0f * dpi, yThresh - 13.0f * dpi), palette::u32(palette::Amber, 0.75f), "7.2");
    ImGui::PopFont();
    dl->AddRect(p0, p1, palette::u32(palette::Border), 4.0f, 0, 1.0f);

    ImGui::InvisibleButton("##EntSpectrum", ImVec2(width, height));
    if (ImGui::IsItemHovered() && bins && count > 0) {
        const float mx = std::clamp((ImGui::GetMousePos().x - p0.x) / width, 0.0f, 0.9999f);
        const size_t idx = static_cast<size_t>(mx * count);
        ImGui::SetTooltip("Região %zu%% - entropia %.2f / 8.00", (idx * 100) / count, bins[idx]);
    }
}

void drawSparkline(const float* samples, size_t count, float width, float height, const ImVec4& color, float dpi) {
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + width, p0.y + height);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, p1, palette::u32(palette::BgMain), 4.0f);

    if (samples && count >= 2) {
        float maxVal = 1.0f;
        for (size_t i = 0; i < count; ++i) maxVal = std::max(maxVal, samples[i]);

        const float padY = 4.0f * dpi;
        const float plotH = std::max(4.0f, height - padY * 2.0f);
        const float stepX = width / static_cast<float>(count - 1);

        ImVec2 prev(p0.x, p1.y - padY - (samples[0] / maxVal) * plotH);
        for (size_t i = 1; i < count; ++i) {
            const ImVec2 cur(p0.x + i * stepX, p1.y - padY - (samples[i] / maxVal) * plotH);
            dl->AddQuadFilled(
                prev, cur,
                ImVec2(cur.x, p1.y - 1.0f), ImVec2(prev.x, p1.y - 1.0f),
                palette::u32(color, 0.14f));
            dl->AddLine(prev, cur, palette::u32(color, 0.92f), 1.5f);
            prev = cur;
        }
    }
    dl->AddRect(p0, p1, palette::u32(palette::Border), 4.0f, 0, 1.0f);
    ImGui::Dummy(ImVec2(width, height));
}

void drawSegmentedBar(const BarSegment* segments, size_t count, float width, float height) {
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + width, p0.y + height);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, p1, palette::u32(palette::BgMain), 3.0f);

    float total = 0.0f;
    for (size_t i = 0; i < count; ++i) total += std::max(0.0f, segments[i].value);
    if (total > 0.0f) {
        float x = p0.x;
        for (size_t i = 0; i < count; ++i) {
            if (segments[i].value <= 0.0f) continue;
            const float w = std::max(3.0f, (segments[i].value / total) * width);
            const float nx = std::min(p1.x, x + w);
            dl->AddRectFilled(ImVec2(x, p0.y), ImVec2(nx, p1.y), palette::u32(segments[i].color), 2.0f);
            x = nx + 1.0f;
            if (x >= p1.x) break;
        }
    }
    dl->AddRect(p0, p1, palette::u32(palette::Border), 3.0f, 0, 1.0f);
    ImGui::Dummy(ImVec2(width, height));
}

bool toggleSwitch(const char* id, bool* value, float dpi) {
    const float w = std::round(36.0f * dpi);
    const float h = std::round(20.0f * dpi);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    if (clicked) *value = !*value;

    const bool hovered = ImGui::IsItemHovered();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec4 bg = *value
        ? (hovered ? palette::BlueHover : palette::Blue)
        : (hovered ? palette::BgActive : palette::BgHover);
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), palette::u32(bg), h * 0.5f);
    dl->AddRect(p, ImVec2(p.x + w, p.y + h),
                palette::u32(*value ? palette::BlueHover : palette::BorderStrong, 0.7f), h * 0.5f, 0, 1.0f);

    const float r = h * 0.36f;
    const float cx = *value ? (p.x + w - h * 0.5f) : (p.x + h * 0.5f);
    dl->AddCircleFilled(ImVec2(cx, p.y + h * 0.5f), r, IM_COL32(242, 245, 250, 255), 16);
    return clicked;
}

bool primaryButton(const char* label, const ImVec2& size) {
    ImGui::PushStyleColor(ImGuiCol_Button, palette::Blue);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, palette::BlueHover);
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, palette::BlueActive);
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.32f, 0.62f, 0.99f, 0.75f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, 1, 1, 1));
    const bool hit = ImGui::Button(label, size);
    ImGui::PopStyleColor(5);
    return hit;
}

bool secondaryButton(const char* label, const ImVec2& size) {
    ImGui::PushStyleColor(ImGuiCol_Button, palette::BgHover);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, palette::BgActive);
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.17f, 0.20f, 0.25f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Border, palette::BorderStrong);
    ImGui::PushStyleColor(ImGuiCol_Text, palette::TextPrimary);
    const bool hit = ImGui::Button(label, size);
    ImGui::PopStyleColor(5);
    return hit;
}

bool dangerButton(const char* label, const ImVec2& size) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.855f, 0.212f, 0.200f, 0.13f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.855f, 0.212f, 0.200f, 0.88f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.74f, 0.16f, 0.15f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.855f, 0.212f, 0.200f, 0.48f));
    ImGui::PushStyleColor(ImGuiCol_Text, palette::TextPrimary);
    const bool hit = ImGui::Button(label, size);
    ImGui::PopStyleColor(5);
    return hit;
}

bool chipButton(const char* label, bool selected, const ImVec4& accent, float height) {
    if (selected) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(accent.x, accent.y, accent.z, 0.18f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(accent.x, accent.y, accent.z, 0.26f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(accent.x, accent.y, accent.z, 0.32f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(accent.x, accent.y, accent.z, 0.62f));
        ImGui::PushStyleColor(ImGuiCol_Text, palette::TextPrimary);
    } else {
        ImGui::PushStyleColor(ImGuiCol_Button, palette::BgSurface);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, palette::BgHover);
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, palette::BgActive);
        ImGui::PushStyleColor(ImGuiCol_Border, palette::Border);
        ImGui::PushStyleColor(ImGuiCol_Text, palette::TextSecondary);
    }
    const bool hit = ImGui::Button(label, ImVec2(0, height));
    ImGui::PopStyleColor(5);
    return hit;
}

void drawIcon(ImDrawList* dl, Icon kind, const ImVec2& c, float s, ImU32 col, float t) {
    const float r = s * 0.5f;
    switch (kind) {
        case Icon::Overview: {
            const float g = r * 0.18f, b = r * 0.88f;
            dl->AddRect(ImVec2(c.x - b, c.y - b), ImVec2(c.x - g, c.y - g), col, 1.5f, 0, t);
            dl->AddRect(ImVec2(c.x + g, c.y - b), ImVec2(c.x + b, c.y - g), col, 1.5f, 0, t);
            dl->AddRect(ImVec2(c.x - b, c.y + g), ImVec2(c.x - g, c.y + b), col, 1.5f, 0, t);
            dl->AddRect(ImVec2(c.x + g, c.y + g), ImVec2(c.x + b, c.y + b), col, 1.5f, 0, t);
            break;
        }
        case Icon::Scanner:
            dl->AddCircle(c, r * 0.72f, col, 20, t);
            dl->AddCircleFilled(c, r * 0.15f, col, 10);
            dl->AddLine(ImVec2(c.x, c.y - r), ImVec2(c.x, c.y - r * 0.48f), col, t);
            dl->AddLine(ImVec2(c.x, c.y + r * 0.48f), ImVec2(c.x, c.y + r), col, t);
            dl->AddLine(ImVec2(c.x - r, c.y), ImVec2(c.x - r * 0.48f, c.y), col, t);
            dl->AddLine(ImVec2(c.x + r * 0.48f, c.y), ImVec2(c.x + r, c.y), col, t);
            break;
        case Icon::XRay: {
            const float w = r * 0.72f, h = r * 0.88f;
            dl->AddRect(ImVec2(c.x - w, c.y - h), ImVec2(c.x + w, c.y + h), col, 1.5f, 0, t);
            dl->AddLine(ImVec2(c.x - w * 0.5f, c.y - h * 0.32f), ImVec2(c.x + w * 0.5f, c.y - h * 0.32f), col, t);
            dl->AddLine(ImVec2(c.x - w * 0.5f, c.y),             ImVec2(c.x + w * 0.5f, c.y), col, t);
            dl->AddLine(ImVec2(c.x - w * 0.5f, c.y + h * 0.32f), ImVec2(c.x + w * 0.2f, c.y + h * 0.32f), col, t);
            break;
        }
        case Icon::Processes: {
            ImVec2 pts[6] = {
                {c.x - r * 0.92f, c.y + r * 0.1f},
                {c.x - r * 0.45f, c.y + r * 0.1f},
                {c.x - r * 0.20f, c.y - r * 0.65f},
                {c.x + r * 0.18f, c.y + r * 0.68f},
                {c.x + r * 0.46f, c.y - r * 0.12f},
                {c.x + r * 0.92f, c.y - r * 0.12f}
            };
            dl->AddPolyline(pts, 6, col, 0, t);
            break;
        }
        case Icon::Persistence: {
            dl->AddCircle(ImVec2(c.x - r * 0.55f, c.y - r * 0.50f), r * 0.20f, col, 10, t);
            dl->AddCircle(ImVec2(c.x - r * 0.55f, c.y),             r * 0.20f, col, 10, t);
            dl->AddCircle(ImVec2(c.x - r * 0.55f, c.y + r * 0.50f), r * 0.20f, col, 10, t);
            dl->AddLine(ImVec2(c.x - r * 0.12f, c.y - r * 0.50f), ImVec2(c.x + r * 0.85f, c.y - r * 0.50f), col, t);
            dl->AddLine(ImVec2(c.x - r * 0.12f, c.y),             ImVec2(c.x + r * 0.85f, c.y), col, t);
            dl->AddLine(ImVec2(c.x - r * 0.12f, c.y + r * 0.50f), ImVec2(c.x + r * 0.62f, c.y + r * 0.50f), col, t);
            break;
        }
        case Icon::Quarantine: {
            const float w = r * 0.80f;
            dl->AddRect(ImVec2(c.x - w, c.y - r * 0.16f), ImVec2(c.x + w, c.y + r * 0.84f), col, 1.6f, 0, t);
            dl->PathArcTo(ImVec2(c.x, c.y - r * 0.16f), r * 0.46f, kPi, kPi * 2.0f, 12);
            dl->PathStroke(col, 0, t);
            break;
        }
        case Icon::Settings: {
            const float w = r * 0.86f;
            for (int row = -1; row <= 1; ++row) {
                const float y = c.y + row * r * 0.58f;
                dl->AddLine(ImVec2(c.x - w, y), ImVec2(c.x + w, y), col, t);
                dl->AddCircleFilled(ImVec2(c.x + (row == 0 ? r * 0.32f : -r * 0.28f), y), r * 0.20f, col, 10);
            }
            break;
        }
        case Icon::Folder: {
            ImVec2 pts[6] = {
                {c.x - r * 0.85f, c.y - r * 0.65f},
                {c.x - r * 0.18f, c.y - r * 0.65f},
                {c.x,             c.y - r * 0.36f},
                {c.x + r * 0.85f, c.y - r * 0.36f},
                {c.x + r * 0.85f, c.y + r * 0.68f},
                {c.x - r * 0.85f, c.y + r * 0.68f}
            };
            dl->AddPolyline(pts, 6, col, ImDrawFlags_Closed, t);
            break;
        }
        case Icon::Globe:
            dl->AddCircle(c, r * 0.82f, col, 20, t);
            dl->AddLine(ImVec2(c.x - r * 0.82f, c.y), ImVec2(c.x + r * 0.82f, c.y), col, t);
            dl->AddEllipse(c, ImVec2(r * 0.38f, r * 0.82f), col, 0.0f, 16, t);
            break;
        case Icon::Shield: {
            ImVec2 pts[4] = {
                {c.x, c.y - r * 0.9f},
                {c.x + r * 0.82f, c.y},
                {c.x, c.y + r * 0.9f},
                {c.x - r * 0.82f, c.y}
            };
            dl->AddPolyline(pts, 4, col, ImDrawFlags_Closed, t);
            break;
        }
        case Icon::Radar:
            dl->AddCircle(c, r * 0.82f, col, 20, t);
            dl->AddCircle(c, r * 0.42f, col, 16, t * 0.8f);
            dl->AddLine(c, ImVec2(c.x + r * 0.58f, c.y - r * 0.58f), col, t);
            break;
        case Icon::Export:
            dl->AddLine(ImVec2(c.x, c.y + r * 0.3f), ImVec2(c.x, c.y - r * 0.72f), col, t);
            dl->AddLine(ImVec2(c.x - r * 0.35f, c.y - r * 0.35f), ImVec2(c.x, c.y - r * 0.72f), col, t);
            dl->AddLine(ImVec2(c.x + r * 0.35f, c.y - r * 0.35f), ImVec2(c.x, c.y - r * 0.72f), col, t);
            dl->AddLine(ImVec2(c.x - r * 0.75f, c.y + r * 0.65f), ImVec2(c.x + r * 0.75f, c.y + r * 0.65f), col, t);
            break;
    }
}

void sectionHeading(const char* text, const Fonts& fonts) {
    ImGui::PushFont(fonts.semibold);
    ImGui::TextColored(palette::TextPrimary, "%s", text);
    ImGui::PopFont();
}

void hairlineRule(float verticalMargin) {
    ImGui::Dummy(ImVec2(0, verticalMargin));
    const ImVec2 p = ImGui::GetCursorScreenPos();
    ImGui::GetWindowDrawList()->AddLine(
        p, ImVec2(p.x + ImGui::GetContentRegionAvail().x, p.y), palette::u32(palette::Border), 1.0f);
    ImGui::Dummy(ImVec2(0, verticalMargin + 1.0f));
}

} // namespace crivo::ui
