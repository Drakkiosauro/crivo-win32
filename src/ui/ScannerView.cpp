// Multi-thread scanner view with clickable scope cards, live throughput sparkline and detections table.
#include "ui/Views.hpp"

#include "core/Text.hpp"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"

#include <imgui.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>

namespace crivo::ui {

namespace {

bool scopeCard(const char* id, const char* title, const char* desc, Icon icon,
               bool selected, float w, float h, float dpi, const Fonts& fonts) {
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    const bool hov = ImGui::IsItemHovered();
    ImDrawList* dl = ImGui::GetWindowDrawList();

    const ImVec4 bg = selected ? ImVec4(0.184f, 0.506f, 0.969f, 0.11f)
                               : (hov ? palette::BgHover : palette::BgSurface);
    const ImVec4 br = selected ? ImVec4(0.184f, 0.506f, 0.969f, 0.65f)
                               : (hov ? palette::BorderStrong : palette::Border);
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), palette::u32(bg), 6.0f * dpi);
    dl->AddRect(p, ImVec2(p.x + w, p.y + h), palette::u32(br), 6.0f * dpi, 0, 1.0f);

    drawIcon(dl, icon, ImVec2(p.x + 20.0f * dpi, p.y + 22.0f * dpi), 15.0f * dpi,
             palette::u32(selected ? palette::BlueHover : palette::TextSecondary), 1.4f);

    dl->AddText(fonts.semibold, fonts.semibold->FontSize,
                ImVec2(p.x + 36.0f * dpi, p.y + 13.0f * dpi),
                palette::u32(palette::TextPrimary), title);
    dl->AddText(fonts.smallText, fonts.smallText->FontSize,
                ImVec2(p.x + 14.0f * dpi, p.y + 39.0f * dpi),
                palette::u32(palette::TextMuted), desc, nullptr, w - 26.0f * dpi);
    return clicked;
}

void statItem(const char* label, const std::string& val, const ImVec4& col, const Fonts& fonts, float dpi) {
    ImGui::BeginGroup();
    ImGui::PushFont(fonts.micro);
    ImGui::TextColored(palette::TextMuted, "%s", label);
    ImGui::PopFont();
    ImGui::PushFont(fonts.mono);
    ImGui::TextColored(col, "%s", val.c_str());
    ImGui::PopFont();
    ImGui::EndGroup();
    ImGui::SameLine(0, 20.0f * dpi);
}

} // namespace

void renderScanner(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;
    const auto& prog = app.scanProgress();

    // Header
    ImGui::PushFont(app.fonts.title);
    ImGui::TextColored(palette::TextPrimary, "Scanner");
    ImGui::PopFont();

    if (!prog.running) {
        const float bw = 152.0f * dpi;
        ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi, ImGui::GetCursorStartPos().x + availW - bw));
        if (primaryButton("Iniciar varredura", ImVec2(bw, 32.0f * dpi))) {
            static constexpr ScanScope kMap[4] = {
                ScanScope::Quick, ScanScope::CriticalFolders, ScanScope::FullSystem, ScanScope::CustomFolder
            };
            app.startScan(kMap[std::clamp(app.scanScopeIdx, 0, 3)], app.customFolderBuf, app.scanIgnoreCache);
        }
    } else {
        const float pw = 96.0f * dpi, cw = 96.0f * dpi;
        ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi,
                                 ImGui::GetCursorStartPos().x + availW - pw - cw - 8.0f * dpi));
        if (secondaryButton(prog.paused ? "Retomar" : "Pausar", ImVec2(pw, 32.0f * dpi))) {
            app.scanner().togglePause();
        }
        ImGui::SameLine(0, 8.0f * dpi);
        ImGui::BeginDisabled(prog.cancelling);
        if (dangerButton(prog.cancelling ? "Parando..." : "Cancelar", ImVec2(cw, 32.0f * dpi))) {
            app.scanner().cancel();
        }
        ImGui::EndDisabled();
    }

    ImGui::PushFont(app.fonts.smallText);
    ImGui::TextColored(palette::TextSecondary, "Varredura paralela com cache SQLite, assinatura Authenticode e inspeção de .zip.");
    ImGui::PopFont();

    // 4 Clickable Scope Cards
    const float gap = 10.0f * dpi;
    const float scW = (availW - gap * 3.0f) * 0.25f;
    const float scH = 68.0f * dpi;
    ImGui::BeginDisabled(prog.running);
    if (scopeCard("##ScQuick", "Scan rápido", "Downloads, Desktop, Temp e AppData", Icon::Radar, app.scanScopeIdx == 0, scW, scH, dpi, app.fonts)) app.scanScopeIdx = 0;
    ImGui::SameLine(0, gap);
    if (scopeCard("##ScCrit", "Pastas críticas", "Perfil do usuário, ProgramData e Tasks", Icon::Shield, app.scanScopeIdx == 1, scW, scH, dpi, app.fonts)) app.scanScopeIdx = 1;
    ImGui::SameLine(0, gap);
    if (scopeCard("##ScFull", "PC completo", "Todos os discos locais fixos", Icon::Scanner, app.scanScopeIdx == 2, scW, scH, dpi, app.fonts)) app.scanScopeIdx = 2;
    ImGui::SameLine(0, gap);
    if (scopeCard("##ScCust", "Pasta específica", "Escolha qualquer diretório do PC", Icon::Folder, app.scanScopeIdx == 3, scW, scH, dpi, app.fonts)) app.scanScopeIdx = 3;

    if (app.scanScopeIdx == 3) {
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::SetNextItemWidth(availW - 118.0f * dpi);
        ImGui::InputTextWithHint("##CustDir", "C:\\Caminho\\da\\pasta", app.customFolderBuf, sizeof(app.customFolderBuf));
        ImGui::PopFont();
        ImGui::SameLine(0, 8.0f * dpi);
        if (secondaryButton("Procurar...", ImVec2(110.0f * dpi, 0))) {
            const std::string picked = app.pickFolder("Selecionar pasta para varrer");
            if (!picked.empty()) std::snprintf(app.customFolderBuf, sizeof(app.customFolderBuf), "%s", picked.c_str());
        }
    }

    ImGui::PushFont(app.fonts.smallText);
    ImGui::Checkbox("Ignorar cache SQLite nesta execução", &app.scanIgnoreCache);
    ImGui::SameLine(0, 18.0f * dpi);
    ImGui::TextColored(palette::TextMuted, "Pool: %u threads", app.config().effectiveThreadCount());
    ImGui::PopFont();
    ImGui::EndDisabled();

    // Progress + Live Throughput Sparkline Card
    const float progH = 128.0f * dpi;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * dpi, 13.0f * dpi));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(6.0f * dpi, 6.0f * dpi));
    if (ImGui::BeginChild("##ScanTelemetry", ImVec2(availW, progH), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
        decorateCard(6.0f * dpi);

        const float sparkW = 210.0f * dpi;
        const float leftW = std::max(300.0f * dpi, ImGui::GetContentRegionAvail().x - sparkW - 18.0f * dpi);

        ImGui::BeginGroup();
        ImGui::PushFont(app.fonts.smallText);
        if (prog.running) {
            ImGui::TextColored(prog.paused ? palette::Amber : palette::TextPrimary, "%s  %s",
                               prog.paused ? "Pausado:" : (prog.enumerating ? "Enumerando:" : "Analisando:"),
                               prog.scopeLabel.c_str());
        } else if (prog.finished) {
            ImGui::TextColored(prog.cancelled ? palette::Amber : palette::Green, "%s: %s",
                               prog.cancelled ? "Cancelado" : "Concluído", prog.scopeLabel.c_str());
        } else {
            ImGui::TextColored(palette::TextMuted, "Aguardando início.");
        }

        char pct[64]{};
        float frac = 0.0f;
        if (prog.filesDiscovered > 0) {
            frac = std::clamp(static_cast<float>(prog.filesScanned) / static_cast<float>(prog.filesDiscovered), 0.0f, 1.0f);
            if (prog.enumerating && frac > 0.96f) frac = 0.96f;
            if (prog.enumerating) {
                std::snprintf(pct, sizeof(pct), "%llu / %llu+",
                              static_cast<unsigned long long>(prog.filesScanned),
                              static_cast<unsigned long long>(prog.filesDiscovered));
            } else {
                std::snprintf(pct, sizeof(pct), "%llu / %llu (%.1f%%)",
                              static_cast<unsigned long long>(prog.filesScanned),
                              static_cast<unsigned long long>(prog.filesDiscovered), frac * 100.0f);
            }
        } else if (prog.finished) {
            frac = prog.cancelled ? 0.0f : 1.0f;
            std::snprintf(pct, sizeof(pct), "0 arquivos elegíveis");
        } else {
            std::snprintf(pct, sizeof(pct), "-");
        }
        ImGui::PopFont();

        ImGui::PushFont(app.fonts.monoSmall);
        const ImVec2 ps = ImGui::CalcTextSize(pct);
        ImGui::SameLine(16.0f * dpi + leftW - ps.x);
        ImGui::TextColored(palette::TextSecondary, "%s", pct);
        ImGui::PopFont();

        // Progress bar
        const float bh = 8.0f * dpi;
        const ImVec2 bp = ImGui::GetCursorScreenPos();
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddRectFilled(bp, ImVec2(bp.x + leftW, bp.y + bh), palette::u32(palette::BgMain), 3.0f);
        if (prog.running && prog.enumerating && prog.filesDiscovered == 0) {
            const float t = std::fmod(static_cast<float>(ImGui::GetTime()) * 0.45f, 1.0f);
            const float sw = leftW * 0.22f;
            dl->AddRectFilled(ImVec2(bp.x + t * (leftW - sw), bp.y),
                              ImVec2(bp.x + t * (leftW - sw) + sw, bp.y + bh), palette::u32(palette::Blue), 3.0f);
        } else if (frac > 0.0f) {
            const ImVec4 bc = prog.paused ? palette::Amber
                            : (prog.finished && !prog.cancelled && prog.threatsFound == 0 ? palette::Green : palette::Blue);
            dl->AddRectFilled(bp, ImVec2(bp.x + leftW * frac, bp.y + bh), palette::u32(bc), 3.0f);
        }
        dl->AddRect(bp, ImVec2(bp.x + leftW, bp.y + bh), palette::u32(palette::Border), 3.0f, 0, 1.0f);
        ImGui::Dummy(ImVec2(leftW, bh));

        ImGui::PushFont(app.fonts.monoSmall);
        const std::string cur = (prog.running && !prog.currentFile.empty())
            ? text::clipMiddle(prog.currentFile, 92)
            : (prog.finished ? "Fila finalizada." : " ");
        ImGui::TextColored(palette::TextSecondary, "%s", cur.c_str());
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 2.0f * dpi));
        statItem("ANALISADOS", std::to_string(prog.filesScanned), palette::TextPrimary, app.fonts, dpi);
        statItem("CACHE", std::to_string(prog.cacheHits), palette::TextSecondary, app.fonts, dpi);
        statItem("VOLUME", text::formatBytes(prog.bytesScanned), palette::TextSecondary, app.fonts, dpi);
        statItem("TEMPO", text::formatDuration(prog.elapsedSeconds), palette::TextSecondary, app.fonts, dpi);
        statItem("AMEAÇAS", std::to_string(prog.threatsFound), prog.threatsFound ? palette::Red : palette::TextMuted, app.fonts, dpi);
        statItem("SUSPEITOS", std::to_string(prog.suspiciousFound), prog.suspiciousFound ? palette::Amber : palette::TextMuted, app.fonts, dpi);
        statItem("USO DUPLO", std::to_string(prog.toolsFound), prog.toolsFound ? palette::AmberSoft : palette::TextMuted, app.fonts, dpi);
        ImGui::NewLine();
        ImGui::EndGroup();

        // Right sparkline
        ImGui::SetCursorPos(ImVec2(ImGui::GetWindowWidth() - sparkW - 16.0f * dpi, 13.0f * dpi));
        ImGui::BeginGroup();
        char rateLbl[40]{};
        std::snprintf(rateLbl, sizeof(rateLbl), "%.1f arq/s", prog.filesPerSecond);
        ImGui::PushFont(app.fonts.micro);
        ImGui::TextColored(palette::TextMuted, "TAXA EM TEMPO REAL");
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.mono);
        ImGui::TextColored(palette::BlueHover, "%s", rateLbl);
        ImGui::PopFont();
        const auto& hist = app.rateHistory();
        drawSparkline(hist.data(), hist.size(), sparkW, 52.0f * dpi, palette::Blue, dpi);
        ImGui::EndGroup();
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();

    // Filter chips + Search
    const auto& dets = app.detections();
    size_t nT = 0, nS = 0, nU = 0;
    for (const auto& d : dets) {
        if (d.verdict == Verdict::ConfirmedThreat) ++nT;
        else if (d.verdict == Verdict::Suspicious) ++nS;
        else if (d.verdict == Verdict::ToolInfo) ++nU;
    }

    char fAll[48]{}, fT[48]{}, fS[48]{}, fU[56]{};
    std::snprintf(fAll, sizeof(fAll), "Todos (%zu)", dets.size());
    std::snprintf(fT, sizeof(fT), "Ameaça (%zu)", nT);
    std::snprintf(fS, sizeof(fS), "Suspeito (%zu)", nS);
    std::snprintf(fU, sizeof(fU), "Uso duplo (%zu)", nU);

    const float ch = 27.0f * dpi;
    if (chipButton(fAll, app.scanFilterIdx == 0, palette::Blue, ch)) app.scanFilterIdx = 0;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton(fT, app.scanFilterIdx == 1, palette::Red, ch)) app.scanFilterIdx = 1;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton(fS, app.scanFilterIdx == 2, palette::Amber, ch)) app.scanFilterIdx = 2;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton(fU, app.scanFilterIdx == 3, palette::AmberSoft, ch)) app.scanFilterIdx = 3;

    const float searchW = std::min(270.0f * dpi, std::max(140.0f * dpi, ImGui::GetContentRegionAvail().x - 14.0f * dpi));
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 12.0f * dpi, ImGui::GetCursorStartPos().x + availW - searchW));
    ImGui::SetNextItemWidth(searchW);
    ImGui::InputTextWithHint("##ScanSearch", "Filtrar nome ou caminho...", app.scanSearchBuf, sizeof(app.scanSearchBuf));

    const std::string needle = text::toLowerAscii(text::trim(app.scanSearchBuf));

    // Results Table
    const float tblH = std::max(190.0f * dpi, ImGui::GetContentRegionAvail().y);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    if (ImGui::BeginChild("##ScanTableCard", ImVec2(availW, tblH), ImGuiChildFlags_Borders)) {
        if (dets.empty()) {
            ImGui::SetCursorPos(ImVec2(22.0f * dpi, 26.0f * dpi));
            ImGui::PushFont(app.fonts.smallText);
            if (prog.running) ImGui::TextColored(palette::TextSecondary, "Nenhuma detecção até agora.");
            else if (prog.finished) ImGui::TextColored(palette::Green, "Nenhum arquivo sinalizado nesta varredura.");
            else ImGui::TextColored(palette::TextMuted, "As detecções aparecem aqui conforme a varredura avança.");
            ImGui::PopFont();
        } else {
            constexpr ImGuiTableFlags kFlags =
                ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
            int qIdx = -1, tIdx = -1;
            std::string openPath;

            if (ImGui::BeginTable("##DetTbl", 6, kFlags, ImGui::GetContentRegionAvail())) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Status",        ImGuiTableColumnFlags_WidthFixed, 102.0f * dpi);
                ImGui::TableSetupColumn("Score",         ImGuiTableColumnFlags_WidthFixed, 54.0f * dpi);
                ImGui::TableSetupColumn("Arquivo",       ImGuiTableColumnFlags_WidthStretch, 0.22f);
                ImGui::TableSetupColumn("Classificação", ImGuiTableColumnFlags_WidthStretch, 0.22f);
                ImGui::TableSetupColumn("Caminho",       ImGuiTableColumnFlags_WidthStretch, 0.36f);
                ImGui::TableSetupColumn("Ações",         ImGuiTableColumnFlags_WidthFixed, 206.0f * dpi);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < dets.size(); ++i) {
                    const auto& d = dets[i];
                    if (app.scanFilterIdx == 1 && d.verdict != Verdict::ConfirmedThreat) continue;
                    if (app.scanFilterIdx == 2 && d.verdict != Verdict::Suspicious) continue;
                    if (app.scanFilterIdx == 3 && d.verdict != Verdict::ToolInfo) continue;
                    if (!needle.empty() &&
                        text::toLowerAscii(d.fileName).find(needle) == std::string::npos &&
                        text::toLowerAscii(d.filePath).find(needle) == std::string::npos &&
                        text::toLowerAscii(d.classification).find(needle) == std::string::npos) {
                        continue;
                    }

                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));

                    ImGui::TableSetColumnIndex(0);
                    drawVerdictBadge(d.verdict, dpi);

                    ImGui::TableSetColumnIndex(1);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(scoreColor(d.riskScore), "%3d", d.riskScore);
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextUnformatted(d.fileName.c_str());
                    if (d.zone.fromInternet) {
                        ImGui::SameLine(0, 6.0f * dpi);
                        ImGui::PushFont(app.fonts.micro);
                        drawBadge("WEB", palette::Blue, dpi, 0.14f);
                        ImGui::PopFont();
                    }

                    ImGui::TableSetColumnIndex(3);
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::TextSecondary, "%s", d.classification.c_str());
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(4);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(palette::TextSecondary, "%s", d.filePath.c_str());
                    ImGui::PopFont();
                    if (ImGui::IsItemHovered()) {
                        ImGui::SetTooltip("%s\nSHA-256: %s\n%s", d.filePath.c_str(), d.sha256.c_str(), d.summary.c_str());
                    }

                    ImGui::TableSetColumnIndex(5);
                    const float ah = 23.0f * dpi;
                    if (secondaryButton("Raio-X", ImVec2(58.0f * dpi, ah))) openPath = d.filePath;
                    ImGui::SameLine(0, 5.0f * dpi);
                    if (dangerButton("Isolar", ImVec2(58.0f * dpi, ah))) qIdx = static_cast<int>(i);
                    ImGui::SameLine(0, 5.0f * dpi);
                    ImGui::BeginDisabled(!text::isValidSha256Hex(d.sha256));
                    if (secondaryButton("Confiar", ImVec2(64.0f * dpi, ah))) tIdx = static_cast<int>(i);
                    ImGui::EndDisabled();

                    ImGui::PopID();
                }
                ImGui::EndTable();
            }

            if (!openPath.empty()) app.inspectInXRay(openPath, true);
            else if (qIdx >= 0) app.quarantineAnalysis(AnalysisResult(dets[static_cast<size_t>(qIdx)]));
            else if (tIdx >= 0) {
                const auto copy = dets[static_cast<size_t>(tIdx)];
                app.whitelistHash(copy.sha256, copy.fileName, copy.filePath);
            }
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

} // namespace crivo::ui
