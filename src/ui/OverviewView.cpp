// Overview screen with blended studio hero artwork, real KPI cards and live watchdog feed.
#include "ui/Views.hpp"

#include "core/Text.hpp"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"

#include <imgui.h>

#include <algorithm>
#include <cstdio>
#include <string>

namespace crivo::ui {

namespace {

void kpiCard(const char* id, const char* label, const std::string& value, const std::string& sub,
             const ImVec4& accent, float ratio, float width, float height, float dpi, const Fonts& fonts) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * dpi, 14.0f * dpi));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(4.0f * dpi, 4.0f * dpi));
    if (ImGui::BeginChild(id, ImVec2(width, height), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
        decorateCard(6.0f * dpi);

        ImGui::PushFont(fonts.smallText);
        ImGui::TextColored(palette::TextSecondary, "%s", label);
        ImGui::PopFont();

        ImGui::PushFont(fonts.metric);
        ImGui::TextColored(accent, "%s", value.c_str());
        ImGui::PopFont();

        ImGui::PushFont(fonts.smallText);
        ImGui::TextColored(palette::TextMuted, "%s", sub.c_str());
        ImGui::PopFont();

        // Thin bottom accent micro-bar
        const ImVec2 wp = ImGui::GetWindowPos();
        const ImVec2 ws = ImGui::GetWindowSize();
        const float barY = wp.y + ws.y - 3.0f;
        const float pad = 16.0f * dpi;
        const float barW = ws.x - pad * 2.0f;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddRectFilled(ImVec2(wp.x + pad, barY - 2.0f), ImVec2(wp.x + pad + barW, barY),
                          palette::u32(palette::BgActive), 1.0f);
        if (ratio > 0.0f) {
            dl->AddRectFilled(ImVec2(wp.x + pad, barY - 2.0f),
                              ImVec2(wp.x + pad + barW * std::clamp(ratio, 0.04f, 1.0f), barY),
                              palette::u32(accent, 0.85f), 1.0f);
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

} // namespace

void renderOverview(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;
    const AppConfig cfg = app.config().snapshot();
    const auto& prog = app.scanProgress();

    // Hero status card with blended right-side 3D metallic artwork
    ImVec4 stripe = palette::Blue;
    const char* statusTag = "PRONTO";
    std::string heading = "Nada escaneado ainda";
    std::string detail = "Escolha um tipo de varredura abaixo ou arraste um arquivo para abrir no Raio-X.";

    if (prog.running) {
        stripe = prog.paused ? palette::Amber : palette::Blue;
        statusTag = prog.paused ? "PAUSADO" : "VARRENDO";
        heading = prog.paused ? "Varredura pausada" : "Varredura em andamento";
        char buf[192]{};
        std::snprintf(buf, sizeof(buf), "%s  |  %llu arquivos  |  %.0f arq/s",
                      prog.scopeLabel.c_str(), static_cast<unsigned long long>(prog.filesScanned), prog.filesPerSecond);
        detail = buf;
    } else if (cfg.hasLastScan) {
        if (cfg.lastScanThreats > 0) {
            stripe = palette::Red;
            statusTag = "ATENÇÃO";
            heading = std::to_string(cfg.lastScanThreats) + " ameaça(s) na última varredura";
        } else if (cfg.lastScanSuspicious > 0) {
            stripe = palette::Amber;
            statusTag = "REVISAR";
            heading = std::to_string(cfg.lastScanSuspicious) + " arquivo(s) suspeito(s) para checar";
        } else {
            stripe = palette::Green;
            statusTag = "LIMPO";
            heading = "Nenhuma ameaça na última varredura";
        }
        char buf[220]{};
        std::snprintf(buf, sizeof(buf), "%s  |  %s  |  %llu arquivos (%llu do cache) em %s",
                      cfg.lastScanScopeLabel.c_str(),
                      text::formatUnixTime(cfg.lastScanUnix).c_str(),
                      static_cast<unsigned long long>(cfg.lastScanFilesTotal),
                      static_cast<unsigned long long>(cfg.lastScanCacheHits),
                      text::formatDuration(cfg.lastScanDurationSec).c_str());
        detail = buf;
    }

    const float heroH = 186.0f * dpi;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(26.0f * dpi, 22.0f * dpi));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8.0f * dpi, 7.0f * dpi));
    if (ImGui::BeginChild("##OverviewHero", ImVec2(availW, heroH), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
        const ImVec2 wp = ImGui::GetWindowPos();
        const ImVec2 ws = ImGui::GetWindowSize();
        ImDrawList* dl = ImGui::GetWindowDrawList();

        if (app.textures.hero.valid()) {
            const float artH = ws.y - 2.0f;
            const float aspect = static_cast<float>(app.textures.hero.width) / static_cast<float>(app.textures.hero.height);
            const float artW = std::min(ws.x - 2.0f, artH * aspect * 1.15f);
            dl->AddImageRounded(
                reinterpret_cast<ImTextureID>(app.textures.hero.srv),
                ImVec2(wp.x + ws.x - artW - 1.0f, wp.y + 1.0f),
                ImVec2(wp.x + ws.x - 1.0f, wp.y + ws.y - 1.0f),
                ImVec2(0, 0), ImVec2(1, 1),
                IM_COL32(255, 255, 255, 215), 6.0f * dpi);
        }

        decorateCard(6.0f * dpi, &stripe, 3.5f * dpi);

        ImGui::PushFont(app.fonts.micro);
        drawBadge(statusTag, stripe, dpi, 0.16f);
        ImGui::PopFont();

        ImGui::PushFont(app.fonts.hero);
        ImGui::TextColored(palette::TextPrimary, "%s", heading.c_str());
        ImGui::PopFont();

        ImGui::PushFont(app.fonts.smallText);
        ImGui::PushTextWrapPos(std::max(360.0f * dpi, availW * 0.66f));
        ImGui::TextColored(palette::TextSecondary, "%s", detail.c_str());
        ImGui::PopTextWrapPos();
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 8.0f * dpi));
        const float bh = 33.0f * dpi;
        if (prog.running) {
            if (primaryButton("Acompanhar varredura", ImVec2(180.0f * dpi, bh))) app.activeTab = NavTab::Scanner;
        } else {
            if (primaryButton("Scan rápido", ImVec2(128.0f * dpi, bh))) app.startScan(ScanScope::Quick);
            ImGui::SameLine(0, 8.0f * dpi);
            if (secondaryButton("Scan completo", ImVec2(132.0f * dpi, bh))) app.startScan(ScanScope::FullSystem);
        }
        ImGui::SameLine(0, 8.0f * dpi);
        if (secondaryButton("Abrir no Raio-X", ImVec2(138.0f * dpi, bh))) {
            const std::string picked = app.pickFile("Escolha um arquivo para inspecionar");
            if (!picked.empty()) app.inspectInXRay(picked, true);
        }
        ImGui::SameLine(0, 8.0f * dpi);
        if (secondaryButton("Auditar persistência", ImVec2(158.0f * dpi, bh))) {
            app.activeTab = NavTab::Persistence;
            app.startPersistenceAudit();
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();

    // 4 Real KPI Cards
    const float gap = 12.0f * dpi;
    const float cardW = (availW - gap * 3.0f) * 0.25f;
    const float cardH = 110.0f * dpi;

    const uint64_t fTotal = prog.running ? prog.filesScanned : cfg.lastScanFilesTotal;
    const uint64_t cHits = prog.running ? prog.cacheHits : cfg.lastScanCacheHits;
    const float cacheRatio = (fTotal > 0) ? (static_cast<float>(cHits) / static_cast<float>(fTotal)) : 0.0f;

    const uint32_t threats = prog.running ? prog.threatsFound : cfg.lastScanThreats;
    const uint32_t susp = prog.running ? prog.suspiciousFound : cfg.lastScanSuspicious;
    const uint32_t tools = prog.running ? prog.toolsFound : cfg.lastScanTools;
    const uint32_t alerts = threats + susp;
    const ImVec4 alertCol = threats > 0 ? palette::Red : (susp > 0 ? palette::Amber : palette::TextPrimary);

    const size_t qCount = app.quarantine().count();
    const size_t wlCount = cfg.whitelistedHashes.size() + cfg.whitelistedFolders.size();
    const auto rStats = app.rules().stats();

    kpiCard("##KpiScan", "Arquivos analisados",
            (cfg.hasLastScan || prog.running) ? std::to_string(fTotal) : "-",
            (cfg.hasLastScan || prog.running) ? (std::to_string(cHits) + " direto do cache") : "Sem histórico",
            palette::TextPrimary, cacheRatio, cardW, cardH, dpi, app.fonts);
    ImGui::SameLine(0, gap);
    kpiCard("##KpiAlerts", "Ameaças e suspeitos",
            (cfg.hasLastScan || prog.running) ? std::to_string(alerts) : "-",
            std::to_string(tools) + " de uso duplo",
            alertCol, alerts > 0 ? 1.0f : 0.0f, cardW, cardH, dpi, app.fonts);
    ImGui::SameLine(0, gap);
    kpiCard("##KpiQuar", "Quarentena",
            std::to_string(qCount),
            qCount > 0 ? (text::formatBytes(app.quarantine().totalBytes()) + " isolados") : "Cofre vazio",
            qCount > 0 ? palette::Amber : palette::TextPrimary,
            qCount > 0 ? 1.0f : 0.0f, cardW, cardH, dpi, app.fonts);
    ImGui::SameLine(0, gap);
    kpiCard("##KpiRules", "Regras e whitelist",
            std::to_string(rStats.rulesActive),
            std::to_string(wlCount) + " exclusões cadastradas",
            palette::BlueHover, rStats.rulesActive > 0 ? 0.65f : 0.0f, cardW, cardH, dpi, app.fonts);

    // Bottom split: Left = Live Folder Watchdog panel, Right = Quick Breakdown & Shortcuts
    const float remH = std::max(250.0f * dpi, ImGui::GetContentRegionAvail().y);
    const float rightW = std::clamp(availW * 0.32f, 290.0f * dpi, 380.0f * dpi);
    const float leftW = availW - rightW - gap;

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(18.0f * dpi, 15.0f * dpi));
    if (ImGui::BeginChild("##WatchdogCard", ImVec2(leftW, remH), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);

        sectionHeading("Monitor de pastas em tempo real", app.fonts);
        ImGui::SameLine(0, 10.0f * dpi);
        bool wdOn = app.isWatchdogRunning();
        drawBadge(wdOn ? "Ativo" : "Pausado", wdOn ? palette::Green : palette::TextMuted, dpi, 0.14f);

        const float swW = 36.0f * dpi;
        const float clrW = app.watchdogEvents().empty() ? 0.0f : 72.0f * dpi;
        ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 12.0f * dpi,
                                 ImGui::GetWindowWidth() - swW - clrW - (clrW > 0 ? 26.0f : 18.0f) * dpi));
        if (clrW > 0) {
            if (secondaryButton("Limpar", ImVec2(clrW, 22.0f * dpi))) app.watchdog().clearEvents();
            ImGui::SameLine(0, 8.0f * dpi);
        }
        if (toggleSwitch("##WdToggle", &wdOn, dpi)) {
            app.setWatchdog(wdOn);
        }

        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextMuted, "Vigia Downloads, Desktop, Temp e Startup via ReadDirectoryChangesW.");
        ImGui::PopFont();
        hairlineRule(5.0f * dpi);

        const auto& events = app.watchdogEvents();
        if (events.empty()) {
            const float innerH = ImGui::GetContentRegionAvail().y;
            const float padTop = std::max(20.0f * dpi, innerH * 0.30f);
            ImGui::Dummy(ImVec2(0, padTop));
            ImGui::PushFont(app.fonts.semibold);
            ImGui::TextColored(palette::TextPrimary,
                wdOn ? "Monitor ativo: aguardando novos arquivos"
                     : "Monitor de pastas pausado");
            ImGui::PopFont();
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(palette::TextSecondary,
                wdOn ? "Novos executáveis, scripts e .zip criados nas pastas vigiadas são analisados em segundo plano."
                     : "Ative para inspecionar downloads, scripts e pacotes .zip assim que chegarem ao disco.");
            ImGui::TextColored(palette::TextMuted,
                "Nenhum arquivo é apagado sozinho: alertas ficam registrados nesta lista e na bandeja do Windows.");
            ImGui::PopFont();
            if (!wdOn) {
                ImGui::Dummy(ImVec2(0, 8.0f * dpi));
                if (secondaryButton("Ativar monitor agora", ImVec2(174.0f * dpi, 30.0f * dpi))) {
                    app.setWatchdog(true);
                }
            }
        } else {
            constexpr ImGuiTableFlags kFlags =
                ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
            if (ImGui::BeginTable("##WdTable", 5, kFlags, ImGui::GetContentRegionAvail())) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Hora",     ImGuiTableColumnFlags_WidthFixed, 76.0f * dpi);
                ImGui::TableSetupColumn("Status",   ImGuiTableColumnFlags_WidthFixed, 96.0f * dpi);
                ImGui::TableSetupColumn("Score",    ImGuiTableColumnFlags_WidthFixed, 48.0f * dpi);
                ImGui::TableSetupColumn("Arquivo",  ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("",         ImGuiTableColumnFlags_WidthFixed, 68.0f * dpi);
                ImGui::TableHeadersRow();

                std::string inspectPath;
                for (size_t i = 0; i < events.size(); ++i) {
                    const auto& ev = events[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));

                    ImGui::TableSetColumnIndex(0);
                    const std::string fullTs = text::formatUnixTime(ev.timestampUnix);
                    const std::string clockOnly = fullTs.size() >= 8 ? fullTs.substr(fullTs.size() - 8) : fullTs;
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(palette::TextMuted, "%s", clockOnly.c_str());
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(1);
                    drawVerdictBadge(ev.verdict, dpi);

                    ImGui::TableSetColumnIndex(2);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(scoreColor(ev.riskScore), "%3d", ev.riskScore);
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(3);
                    ImGui::TextUnformatted(ev.fileName.c_str());
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("%s\n%s", ev.filePath.c_str(), ev.reason.c_str());
                    }

                    ImGui::TableSetColumnIndex(4);
                    if (secondaryButton("Raio-X", ImVec2(60.0f * dpi, 22.0f * dpi))) {
                        inspectPath = ev.filePath;
                    }
                    ImGui::PopID();
                }
                ImGui::EndTable();
                if (!inspectPath.empty()) app.inspectInXRay(inspectPath, true);
            }
        }
    }
    ImGui::EndChild();

    ImGui::SameLine(0, gap);

    if (ImGui::BeginChild("##OverviewSideCard", ImVec2(rightW, remH), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);

        sectionHeading("Distribuição e atalhos", app.fonts);
        hairlineRule(5.0f * dpi);

        const float innerW = ImGui::GetContentRegionAvail().x;
        if (cfg.hasLastScan && cfg.lastScanFilesTotal > 0) {
            const uint64_t cleanApprox = (cfg.lastScanFilesTotal > (cfg.lastScanThreats + cfg.lastScanSuspicious + cfg.lastScanTools))
                ? (cfg.lastScanFilesTotal - cfg.lastScanThreats - cfg.lastScanSuspicious - cfg.lastScanTools) : 0;
            const BarSegment segs[4] = {
                {static_cast<float>(cleanApprox), palette::Green},
                {static_cast<float>(cfg.lastScanTools), palette::AmberSoft},
                {static_cast<float>(cfg.lastScanSuspicious), palette::Amber},
                {static_cast<float>(cfg.lastScanThreats), palette::Red}
            };
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(palette::TextSecondary, "Última varredura");
            ImGui::PopFont();
            drawSegmentedBar(segs, 4, innerW, 9.0f * dpi);

            ImGui::PushFont(app.fonts.monoSmall);
            ImGui::TextColored(palette::Green, "Limpos: %llu", static_cast<unsigned long long>(cleanApprox));
            ImGui::TextColored(palette::AmberSoft, "Uso duplo: %u", cfg.lastScanTools);
            ImGui::TextColored(palette::Amber, "Suspeitos: %u", cfg.lastScanSuspicious);
            ImGui::TextColored(palette::Red, "Ameaças: %u", cfg.lastScanThreats);
            ImGui::PopFont();
        } else {
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(palette::TextMuted, "A barra de distribuição aparece após a primeira varredura.");
            ImGui::PopFont();
        }

        hairlineRule(8.0f * dpi);
        ImGui::PushFont(app.fonts.micro);
        ImGui::TextColored(palette::TextMuted, "COBERTURA DO MOTOR");
        ImGui::PopFont();
        ImGui::Dummy(ImVec2(0, 2.0f * dpi));

        auto capRow = [&](const char* k, const char* v, const ImVec4& col) {
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(palette::TextSecondary, "%s", k);
            const ImVec2 vs = ImGui::CalcTextSize(v);
            ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 8.0f, ImGui::GetWindowWidth() - vs.x - 18.0f * dpi));
            ImGui::TextColored(col, "%s", v);
            ImGui::PopFont();
        };
        capRow("Authenticode + Catálogos", "Ativo", palette::Green);
        capRow("Mark-of-the-Web (ADS)", "Ativo", palette::Green);
        capRow("Metadados .NET (#US)", "Ativo", palette::Green);
        capRow("Inspeção de .zip / .msi", cfg.scanArchives ? "Ativo" : "Desligado",
               cfg.scanArchives ? palette::Green : palette::TextMuted);
        capRow("Cache SQLite WAL", cfg.useCache ? "Ativo" : "Desligado",
               cfg.useCache ? palette::Green : palette::TextMuted);

        hairlineRule(8.0f * dpi);
        if (secondaryButton("Ver processos e rede", ImVec2(innerW, 30.0f * dpi))) {
            app.activeTab = NavTab::Processes;
            if (!app.hasProcesses() && !app.isProcessesBusy()) app.refreshProcesses();
        }
        if (secondaryButton("Gerenciar regras JSON", ImVec2(innerW, 30.0f * dpi))) {
            app.settingsSubTab = 2;
            app.activeTab = NavTab::Settings;
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

} // namespace crivo::ui
