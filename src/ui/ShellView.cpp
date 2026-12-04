// Custom integrated titlebar, fixed navigation sidebar and bottom-right toast stack.
#include "ui/Views.hpp"

#include "core/WinPath.hpp"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"
#include "ui/WindowApp.hpp"

#include <imgui.h>

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace crivo::ui {

namespace {

bool chromeButton(const char* id, float w, float h, int kind, bool maximized) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    const bool hov = ImGui::IsItemHovered();
    const bool act = ImGui::IsItemActive();
    const bool isClose = (kind == 2);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (act) {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), isClose ? IM_COL32(176, 40, 34, 255) : palette::u32(palette::BgActive));
    } else if (hov) {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), isClose ? IM_COL32(196, 43, 28, 255) : palette::u32(palette::BgHover));
    }

    const ImU32 fg = (hov && isClose)
        ? IM_COL32(255, 255, 255, 255)
        : palette::u32(hov ? palette::TextPrimary : palette::TextSecondary);
    const float cx = std::round(p.x + w * 0.5f);
    const float cy = std::round(p.y + h * 0.5f);
    const float r = std::round(h * 0.12f);

    if (kind == 0) {
        dl->AddLine(ImVec2(cx - r, cy), ImVec2(cx + r, cy), fg, 1.2f);
    } else if (kind == 1) {
        if (!maximized) {
            dl->AddRect(ImVec2(cx - r, cy - r), ImVec2(cx + r, cy + r), fg, 0.0f, 0, 1.2f);
        } else {
            const float o = std::max(2.0f, std::round(r * 0.36f));
            dl->AddRect(ImVec2(cx - r + o, cy - r), ImVec2(cx + r, cy + r - o), fg, 0.0f, 0, 1.1f);
            dl->AddRectFilled(ImVec2(cx - r, cy - r + o), ImVec2(cx + r - o, cy + r), palette::u32(palette::BgSidebar));
            dl->AddRect(ImVec2(cx - r, cy - r + o), ImVec2(cx + r - o, cy + r), fg, 0.0f, 0, 1.1f);
        }
    } else {
        dl->AddLine(ImVec2(cx - r, cy - r), ImVec2(cx + r, cy + r), fg, 1.25f);
        dl->AddLine(ImVec2(cx + r, cy - r), ImVec2(cx - r, cy + r), fg, 1.25f);
    }
    return clicked;
}

bool navButton(const char* label, Icon icon, bool selected, int count, const ImVec4& badgeCol,
               float width, float dpi, const Fonts& fonts) {
    const float h = std::round(36.0f * dpi);
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(label, ImVec2(width, h));
    const bool hov = ImGui::IsItemHovered();

    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (selected) {
        dl->AddRectFilled(p, ImVec2(p.x + width, p.y + h), palette::u32(palette::BgHover), 6.0f);
        dl->AddRect(p, ImVec2(p.x + width, p.y + h), palette::u32(palette::Border), 6.0f, 0, 1.0f);
        dl->AddRectFilled(
            ImVec2(p.x + 1.0f, p.y + std::round(8.0f * dpi)),
            ImVec2(p.x + std::round(3.2f * dpi), p.y + h - std::round(8.0f * dpi)),
            palette::u32(palette::Blue), 2.0f);
    } else if (hov) {
        dl->AddRectFilled(p, ImVec2(p.x + width, p.y + h), palette::u32(palette::BgSurface), 6.0f);
    }

    const ImVec4 fg = selected ? palette::TextPrimary : (hov ? palette::TextPrimary : palette::TextSecondary);
    drawIcon(dl, icon, ImVec2(p.x + std::round(21.0f * dpi), p.y + h * 0.5f),
             std::round(14.0f * dpi), palette::u32(selected ? palette::BlueHover : fg), 1.35f);

    ImGui::PushFont(selected ? fonts.semibold : fonts.regular);
    const ImVec2 ts = ImGui::CalcTextSize(label);
    dl->AddText(ImVec2(p.x + std::round(38.0f * dpi), p.y + (h - ts.y) * 0.5f), palette::u32(fg), label);
    ImGui::PopFont();

    if (count > 0) {
        char buf[16]{};
        std::snprintf(buf, sizeof(buf), "%d", count);
        ImGui::PushFont(fonts.monoSmall);
        const ImVec2 bs = ImGui::CalcTextSize(buf);
        const float bw = std::max(bs.x + 10.0f * dpi, 20.0f * dpi);
        const float bh = bs.y + 3.0f * dpi;
        const ImVec2 bp(p.x + width - bw - 8.0f * dpi, p.y + (h - bh) * 0.5f);
        dl->AddRectFilled(bp, ImVec2(bp.x + bw, bp.y + bh), palette::u32(badgeCol, 0.17f), 4.0f);
        dl->AddRect(bp, ImVec2(bp.x + bw, bp.y + bh), palette::u32(badgeCol, 0.44f), 4.0f, 0, 1.0f);
        dl->AddText(ImVec2(bp.x + (bw - bs.x) * 0.5f, bp.y + (bh - bs.y) * 0.5f), palette::u32(badgeCol), buf);
        ImGui::PopFont();
    }
    return clicked;
}

void drawToasts(const AppController& app) {
    const auto list = app.copyToasts();
    if (list.empty()) return;

    const float dpi = app.dpi;
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float margin = 16.0f * dpi;
    const float width = 390.0f * dpi;
    float y = vp->Size.y - margin;

    ImDrawList* dl = ImGui::GetForegroundDrawList();
    ImGui::PushFont(app.fonts.smallText);
    for (auto it = list.rbegin(); it != list.rend(); ++it) {
        const float wrap = width - 30.0f * dpi;
        const ImVec2 ts = ImGui::CalcTextSize(it->text.c_str(), nullptr, false, wrap);
        const float h = ts.y + 20.0f * dpi;
        const ImVec2 p0(vp->Size.x - margin - width, y - h);
        const ImVec2 p1(vp->Size.x - margin, y);

        ImVec4 accent = palette::Blue;
        if (it->tone == ToastTone::Success) accent = palette::Green;
        else if (it->tone == ToastTone::Warning) accent = palette::Amber;
        else if (it->tone == ToastTone::Error) accent = palette::Red;

        dl->AddRectFilled(p0, p1, palette::u32(palette::BgSurfaceTop, 0.98f), 6.0f);
        dl->AddRect(p0, p1, palette::u32(palette::BorderStrong), 6.0f, 0, 1.0f);
        dl->AddRectFilled(ImVec2(p0.x + 1, p0.y + 1), ImVec2(p0.x + 4.0f * dpi, p1.y - 1), palette::u32(accent), 3.0f);
        dl->AddText(app.fonts.smallText, app.fonts.smallText->FontSize,
                    ImVec2(p0.x + 15.0f * dpi, p0.y + 10.0f * dpi),
                    palette::u32(palette::TextPrimary), it->text.c_str(), nullptr, wrap);
        y -= (h + 8.0f * dpi);
    }
    ImGui::PopFont();
}

} // namespace

void renderShell(AppController& app, WindowApp& window) {
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    const float dpi = app.dpi;
    const float titleH = window.titlebarHeight();
    const float sideW = std::round(228.0f * dpi);

    ImGui::SetNextWindowPos(vp->Pos);
    ImGui::SetNextWindowSize(vp->Size);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, palette::BgMain);

    constexpr ImGuiWindowFlags kRootFlags =
        ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus;

    if (ImGui::Begin("##CrivoShell", nullptr, kRootFlags)) {
        // Integrated borderless titlebar
        ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSidebar);
        if (ImGui::BeginChild("##Titlebar", ImVec2(vp->Size.x, titleH), ImGuiChildFlags_None,
                              ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 wp = ImGui::GetWindowPos();

            const float iconSz = std::round(22.0f * dpi);
            const ImVec2 iconPos(wp.x + 14.0f * dpi, wp.y + (titleH - iconSz) * 0.5f);
            if (app.textures.mark.valid()) {
                dl->AddImageRounded(reinterpret_cast<ImTextureID>(app.textures.mark.srv),
                                    iconPos, ImVec2(iconPos.x + iconSz, iconPos.y + iconSz),
                                    ImVec2(0, 0), ImVec2(1, 1), IM_COL32_WHITE, 5.0f * dpi);
            } else {
                drawIcon(dl, Icon::Shield, ImVec2(iconPos.x + iconSz * 0.5f, iconPos.y + iconSz * 0.5f),
                         15.0f * dpi, palette::u32(palette::Blue), 1.5f);
            }

            ImGui::SetCursorPos(ImVec2(44.0f * dpi, (titleH - ImGui::GetTextLineHeight()) * 0.5f));
            ImGui::PushFont(app.fonts.semibold);
            ImGui::TextColored(palette::TextPrimary, "Crivo");
            ImGui::PopFont();

            ImGui::SameLine(0, 8.0f * dpi);
            ImGui::PushFont(app.fonts.smallText);
            ImGui::SetCursorPosY((titleH - ImGui::GetTextLineHeight()) * 0.5f);
            ImGui::TextColored(palette::TextMuted, "/");
            ImGui::SameLine(0, 8.0f * dpi);
            ImGui::TextColored(palette::TextSecondary, "Inspeção de arquivos");

            // Status pills on the right of the titlebar
            float rightCursor = wp.x + vp->Size.x - window.controlsWidth() - 12.0f * dpi;
            auto drawTopPill = [&](const char* txt, const ImVec4& dot) {
                const ImVec2 ts = ImGui::CalcTextSize(txt);
                const float pw = ts.x + 26.0f * dpi;
                const float ph = ts.y + 8.0f * dpi;
                const float px = rightCursor - pw;
                const float py = wp.y + (titleH - ph) * 0.5f;
                dl->AddRectFilled(ImVec2(px, py), ImVec2(px + pw, py + ph), palette::u32(palette::BgSurface), 4.0f);
                dl->AddRect(ImVec2(px, py), ImVec2(px + pw, py + ph), palette::u32(palette::Border), 4.0f, 0, 1.0f);
                dl->AddCircleFilled(ImVec2(px + 10.0f * dpi, py + ph * 0.5f), 3.0f * dpi, palette::u32(dot), 12);
                dl->AddText(ImVec2(px + 18.0f * dpi, py + 4.0f * dpi), palette::u32(palette::TextSecondary), txt);
                rightCursor = px - 8.0f * dpi;
            };

            if (app.isWatchdogRunning()) {
                drawTopPill("Monitor ativo", palette::Green);
            }
            const auto& prog = app.scanProgress();
            if (prog.running) {
                char sb[96]{};
                if (prog.paused) {
                    std::snprintf(sb, sizeof(sb), "Pausado (%llu arq.)", static_cast<unsigned long long>(prog.filesScanned));
                } else {
                    std::snprintf(sb, sizeof(sb), "Varrendo  %.0f arq/s", prog.filesPerSecond);
                }
                drawTopPill(sb, prog.paused ? palette::Amber : palette::Blue);
            }
            ImGui::PopFont();

            const float bw = window.controlsWidth() / 3.0f;
            ImGui::SetCursorPos(ImVec2(vp->Size.x - window.controlsWidth(), 0));
            if (chromeButton("##Min", bw, titleH, 0, false)) window.minimize();
            ImGui::SameLine(0, 0);
            if (chromeButton("##Max", bw, titleH, 1, window.isWindowMaximized())) window.toggleMaximize();
            ImGui::SameLine(0, 0);
            if (chromeButton("##Cls", bw, titleH, 2, false)) window.requestClose();

            dl->AddLine(ImVec2(wp.x, wp.y + titleH - 1.0f), ImVec2(wp.x + vp->Size.x, wp.y + titleH - 1.0f),
                        palette::u32(palette::Border), 1.0f);
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();

        // Sidebar + Content
        const float bodyH = std::max(120.0f, vp->Size.y - titleH);

        ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSidebar);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * dpi, 16.0f * dpi));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 4.0f * dpi));
        if (ImGui::BeginChild("##Sidebar", ImVec2(sideW, bodyH), ImGuiChildFlags_AlwaysUseWindowPadding,
                              ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
            const float nw = sideW - 24.0f * dpi;
            const auto& prog = app.scanProgress();
            const int scanAlerts = static_cast<int>(prog.threatsFound + prog.suspiciousFound);
            const ImVec4 scanCol = prog.threatsFound > 0 ? palette::Red : palette::Amber;
            const int qCount = static_cast<int>(app.quarantine().count());
            const int procAlerts = app.hasProcesses() ? static_cast<int>(app.processes().flaggedCount) : 0;
            int persAlerts = 0;
            for (const auto& it : app.persistenceItems()) {
                if (it.verdict == Verdict::Suspicious || it.verdict == Verdict::ConfirmedThreat) ++persAlerts;
            }

            ImGui::PushFont(app.fonts.micro);
            ImGui::SetCursorPosX(18.0f * dpi);
            ImGui::TextColored(palette::TextMuted, "INSPEÇÃO");
            ImGui::PopFont();
            ImGui::Dummy(ImVec2(0, 3.0f * dpi));

            if (navButton("Início", Icon::Overview, app.activeTab == NavTab::Overview, 0, palette::Blue, nw, dpi, app.fonts)) {
                app.activeTab = NavTab::Overview;
            }
            if (navButton("Scanner", Icon::Scanner, app.activeTab == NavTab::Scanner, scanAlerts, scanCol, nw, dpi, app.fonts)) {
                app.activeTab = NavTab::Scanner;
            }
            if (navButton("Raio-X", Icon::XRay, app.activeTab == NavTab::XRay, 0, palette::Blue, nw, dpi, app.fonts)) {
                app.activeTab = NavTab::XRay;
            }

            ImGui::Dummy(ImVec2(0, 14.0f * dpi));
            ImGui::PushFont(app.fonts.micro);
            ImGui::SetCursorPosX(18.0f * dpi);
            ImGui::TextColored(palette::TextMuted, "SISTEMA");
            ImGui::PopFont();
            ImGui::Dummy(ImVec2(0, 3.0f * dpi));

            if (navButton("Processos", Icon::Processes, app.activeTab == NavTab::Processes, procAlerts, palette::Amber, nw, dpi, app.fonts)) {
                app.activeTab = NavTab::Processes;
                if (!app.hasProcesses() && !app.isProcessesBusy()) app.refreshProcesses();
            }
            if (navButton("Persistência", Icon::Persistence, app.activeTab == NavTab::Persistence, persAlerts, palette::Amber, nw, dpi, app.fonts)) {
                app.activeTab = NavTab::Persistence;
                app.refreshPersistenceBackups();
            }
            if (navButton("Quarentena", Icon::Quarantine, app.activeTab == NavTab::Quarantine, qCount, palette::Amber, nw, dpi, app.fonts)) {
                app.quarantine().refresh();
                app.activeTab = NavTab::Quarantine;
            }
            if (navButton("Configurações", Icon::Settings, app.activeTab == NavTab::Settings, 0, palette::Blue, nw, dpi, app.fonts)) {
                app.refreshCacheStats();
                app.activeTab = NavTab::Settings;
            }

            // Bottom runtime card
            const float footH = 88.0f * dpi;
            ImGui::SetCursorPosY(std::max(ImGui::GetCursorPosY() + 14.0f * dpi, bodyH - footH - 14.0f * dpi));
            ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * dpi, 10.0f * dpi));
            ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(4.0f * dpi, 3.0f * dpi));
            if (ImGui::BeginChild("##SideFooter", ImVec2(nw, footH), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
                const AppConfig cfg = app.config().snapshot();
                const auto rStats = app.rules().stats();
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::TextPrimary, "Crivo %s", kAppVersion);
                ImGui::TextColored(palette::TextMuted, "%u threads  |  %zu regras",
                                   app.config().effectiveThreadCount(), rStats.rulesActive);
                ImGui::TextColored(palette::TextMuted, "Modo: %s", sensitivityLabel(cfg.sensitivity));
                ImGui::TextColored(winpath::isProcessElevated() ? palette::Green : palette::TextMuted,
                                   "%s", winpath::isProcessElevated() ? "Sessão: Admin" : "Sessão: Padrão");
                ImGui::PopFont();
            }
            ImGui::EndChild();
            ImGui::PopStyleVar(2);
            ImGui::PopStyleColor();

            ImDrawList* dl = ImGui::GetWindowDrawList();
            const ImVec2 sbPos = ImGui::GetWindowPos();
            dl->AddLine(ImVec2(sbPos.x + sideW - 1.0f, sbPos.y),
                        ImVec2(sbPos.x + sideW - 1.0f, sbPos.y + bodyH),
                        palette::u32(palette::Border), 1.0f);
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor();

        ImGui::SameLine(0, 0);

        const float contentW = std::max(260.0f, vp->Size.x - sideW);
        ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgMain);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(26.0f * dpi, 22.0f * dpi));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8.0f * dpi, 12.0f * dpi));
        if (ImGui::BeginChild("##Content", ImVec2(contentW, bodyH), ImGuiChildFlags_AlwaysUseWindowPadding)) {
            switch (app.activeTab) {
                case NavTab::Overview:    renderOverview(app); break;
                case NavTab::Scanner:     renderScanner(app); break;
                case NavTab::XRay:        renderXRay(app); break;
                case NavTab::Processes:   renderProcesses(app); break;
                case NavTab::Persistence: renderPersistence(app); break;
                case NavTab::Quarantine:  renderQuarantine(app); break;
                case NavTab::Settings:    renderSettings(app); break;
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor();

        if (!window.isWindowMaximized()) {
            ImGui::GetForegroundDrawList()->AddRect(
                vp->Pos, ImVec2(vp->Pos.x + vp->Size.x, vp->Pos.y + vp->Size.y),
                palette::u32(palette::Border), 0.0f, 0, 1.0f);
        }
    }
    ImGui::End();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(2);

    drawToasts(app);
}

} // namespace crivo::ui
