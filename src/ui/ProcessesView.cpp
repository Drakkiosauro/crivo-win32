// Live running processes screen with cached Authenticode signatures and active TCP/UDP sockets.
#include "ui/Views.hpp"

#include "core/Text.hpp"
#include "core/WinPath.hpp"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"

#include <imgui.h>

#include <algorithm>
#include <cstdio>
#include <string>

namespace crivo::ui {

namespace {

void miniCard(const char* id, const char* label, const std::string& val, const ImVec4& col,
              float w, float h, float dpi, const Fonts& fonts) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f * dpi, 10.0f * dpi));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(2, 2));
    if (ImGui::BeginChild(id, ImVec2(w, h), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
        decorateCard(6.0f * dpi);
        ImGui::PushFont(fonts.micro);
        ImGui::TextColored(palette::TextMuted, "%s", label);
        ImGui::PopFont();
        ImGui::PushFont(fonts.title);
        ImGui::TextColored(col, "%s", val.c_str());
        ImGui::PopFont();
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

} // namespace

void renderProcesses(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;
    const bool busy = app.isProcessesBusy();
    const auto& snap = app.processes();

    ImGui::PushFont(app.fonts.title);
    ImGui::TextColored(palette::TextPrimary, "Processos e rede");
    ImGui::PopFont();

    const float btnW = 136.0f * dpi;
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi, ImGui::GetCursorStartPos().x + availW - btnW));
    ImGui::BeginDisabled(busy);
    if (primaryButton(busy ? "Atualizando..." : "Atualizar lista", ImVec2(btnW, 30.0f * dpi))) {
        app.refreshProcesses();
    }
    ImGui::EndDisabled();

    ImGui::PushFont(app.fonts.smallText);
    if (app.hasProcesses()) {
        ImGui::TextColored(palette::TextSecondary, "Captura de %s. Clique em um processo para ver linha de comando e sockets.",
                           text::formatUnixTime(snap.capturedAtUnix).c_str());
    } else {
        ImGui::TextColored(palette::TextSecondary, "Processos ativos, assinatura digital, linha de comando e conexões TCP/UDP.");
    }
    ImGui::PopFont();

    // 4 compact stat cards
    const float gap = 10.0f * dpi;
    const float cw = (availW - gap * 3.0f) * 0.25f;
    const float ch = 66.0f * dpi;
    miniCard("##PcCnt", "PROCESSOS", app.hasProcesses() ? std::to_string(snap.processes.size()) : "-",
             palette::TextPrimary, cw, ch, dpi, app.fonts);
    ImGui::SameLine(0, gap);
    miniCard("##PcRam", "MEMÓRIA (WS)", app.hasProcesses() ? text::formatBytes(snap.totalWorkingSetBytes) : "-",
             palette::TextPrimary, cw, ch, dpi, app.fonts);
    ImGui::SameLine(0, gap);
    miniCard("##PcNet", "CONEXÕES EXTERNAS", app.hasProcesses() ? std::to_string(snap.externalConnections) : "-",
             snap.externalConnections > 0 ? palette::BlueHover : palette::TextSecondary, cw, ch, dpi, app.fonts);
    ImGui::SameLine(0, gap);
    miniCard("##PcFlag", "COM ALERTA", app.hasProcesses() ? std::to_string(snap.flaggedCount) : "-",
             snap.flaggedCount > 0 ? palette::Amber : palette::Green, cw, ch, dpi, app.fonts);

    // Filter row
    const float fh = 27.0f * dpi;
    if (chipButton("Todos", app.procFilterIdx == 0, palette::Blue, fh)) app.procFilterIdx = 0;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Com rede", app.procFilterIdx == 1, palette::Blue, fh)) app.procFilterIdx = 1;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Sem assinatura", app.procFilterIdx == 2, palette::AmberSoft, fh)) app.procFilterIdx = 2;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Alertas", app.procFilterIdx == 3, palette::Red, fh)) app.procFilterIdx = 3;

    const float sw = std::min(260.0f * dpi, std::max(140.0f * dpi, ImGui::GetContentRegionAvail().x - 14.0f * dpi));
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 12.0f * dpi, ImGui::GetCursorStartPos().x + availW - sw));
    ImGui::SetNextItemWidth(sw);
    ImGui::InputTextWithHint("##ProcQ", "Filtrar nome, PID ou IP...", app.procSearchBuf, sizeof(app.procSearchBuf));

    const std::string q = text::toLowerAscii(text::trim(app.procSearchBuf));

    // Master-detail split
    const float remH = std::max(280.0f * dpi, ImGui::GetContentRegionAvail().y);
    const ProcessInfo* selected = nullptr;
    for (const auto& p : snap.processes) {
        if (p.pid == app.selectedPid) { selected = &p; break; }
    }
    const float detailH = selected ? 200.0f * dpi : 0.0f;
    const float listH = std::max(180.0f * dpi, remH - (selected ? (detailH + 10.0f * dpi) : 0.0f));

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    if (ImGui::BeginChild("##ProcListCard", ImVec2(availW, listH), ImGuiChildFlags_Borders)) {
        if (!app.hasProcesses()) {
            ImGui::SetCursorPos(ImVec2(22.0f * dpi, 24.0f * dpi));
            ImGui::TextColored(palette::TextSecondary, busy ? "Coletando processos, assinaturas e tabela TCP/UDP..." : "Clique em Atualizar lista.");
        } else {
            constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                           ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
            std::string inspectPath;
            if (ImGui::BeginTable("##ProcTbl", 7, kF, ImGui::GetContentRegionAvail())) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("PID",        ImGuiTableColumnFlags_WidthFixed, 64.0f * dpi);
                ImGui::TableSetupColumn("Processo",   ImGuiTableColumnFlags_WidthStretch, 0.22f);
                ImGui::TableSetupColumn("Assinatura", ImGuiTableColumnFlags_WidthFixed, 150.0f * dpi);
                ImGui::TableSetupColumn("RAM",        ImGuiTableColumnFlags_WidthFixed, 82.0f * dpi);
                ImGui::TableSetupColumn("Rede",       ImGuiTableColumnFlags_WidthFixed, 84.0f * dpi);
                ImGui::TableSetupColumn("Nota / Caminho", ImGuiTableColumnFlags_WidthStretch, 0.42f);
                ImGui::TableSetupColumn("Ações",      ImGuiTableColumnFlags_WidthFixed, 134.0f * dpi);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < snap.processes.size(); ++i) {
                    const auto& p = snap.processes[i];
                    if (app.procFilterIdx == 1 && p.connections.empty()) continue;
                    if (app.procFilterIdx == 2 && p.signatureStatus != SignatureStatus::Unsigned) continue;
                    if (app.procFilterIdx == 3 && p.note.empty()) continue;

                    if (!q.empty()) {
                        bool hit = text::toLowerAscii(p.name).find(q) != std::string::npos ||
                                   std::to_string(p.pid).find(q) != std::string::npos ||
                                   text::toLowerAscii(p.imagePath).find(q) != std::string::npos;
                        if (!hit) {
                            for (const auto& ep : p.connections) {
                                if (ep.remoteAddr.find(q) != std::string::npos) { hit = true; break; }
                            }
                        }
                        if (!hit) continue;
                    }

                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(p.pid));
                    const bool isSel = (app.selectedPid == p.pid);

                    ImGui::TableSetColumnIndex(0);
                    char pidStr[16]{};
                    std::snprintf(pidStr, sizeof(pidStr), "%u", p.pid);
                    ImGui::PushFont(app.fonts.monoSmall);
                    if (ImGui::Selectable(pidStr, isSel, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
                        app.selectedPid = p.pid;
                        selected = &p;
                    }
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextColored(!p.note.empty() ? palette::Amber : palette::TextPrimary, "%s", p.name.c_str());
                    if (p.elevated) {
                        ImGui::SameLine(0, 6.0f * dpi);
                        ImGui::PushFont(app.fonts.micro);
                        drawBadge("ADM", palette::TextSecondary, dpi, 0.10f);
                        ImGui::PopFont();
                    }

                    ImGui::TableSetColumnIndex(2);
                    if (p.signatureStatus == SignatureStatus::ValidTrustedVendor || p.signatureStatus == SignatureStatus::ValidOther) {
                        ImGui::PushFont(app.fonts.smallText);
                        ImGui::TextColored(palette::Green, "%s", text::clipEnd(p.signerName.empty() ? "Válida" : p.signerName, 22).c_str());
                        ImGui::PopFont();
                    } else if (p.signatureStatus == SignatureStatus::Unsigned) {
                        drawBadge("Sem assinatura", palette::AmberSoft, dpi, 0.12f);
                    } else if (p.signatureStatus == SignatureStatus::InvalidTampered) {
                        drawBadge("Adulterada", palette::Red, dpi, 0.17f);
                    } else {
                        ImGui::PushFont(app.fonts.smallText);
                        ImGui::TextColored(palette::TextMuted, "%s", p.accessDenied ? "Protegido" : "-");
                        ImGui::PopFont();
                    }

                    ImGui::TableSetColumnIndex(3);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(palette::TextSecondary, "%s", p.workingSetBytes ? text::formatBytes(p.workingSetBytes).c_str() : "-");
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(4);
                    ImGui::PushFont(app.fonts.monoSmall);
                    if (p.externalConnCount > 0) {
                        ImGui::TextColored(palette::BlueHover, "%u ext / %zu", p.externalConnCount, p.connections.size());
                    } else if (!p.connections.empty()) {
                        ImGui::TextColored(palette::TextSecondary, "%zu loc", p.connections.size());
                    } else {
                        ImGui::TextColored(palette::TextMuted, "-");
                    }
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(5);
                    if (!p.note.empty()) {
                        ImGui::PushFont(app.fonts.smallText);
                        ImGui::TextColored(palette::Amber, "%s", p.note.c_str());
                        ImGui::PopFont();
                    } else {
                        ImGui::PushFont(app.fonts.monoSmall);
                        ImGui::TextColored(palette::TextMuted, "%s", p.imagePath.empty() ? "Sem acesso" : text::clipMiddle(p.imagePath, 62).c_str());
                        ImGui::PopFont();
                    }

                    ImGui::TableSetColumnIndex(6);
                    ImGui::BeginDisabled(p.imagePath.empty());
                    if (secondaryButton("Raio-X", ImVec2(58.0f * dpi, 22.0f * dpi))) inspectPath = p.imagePath;
                    ImGui::EndDisabled();
                    ImGui::SameLine(0, 5.0f * dpi);
                    ImGui::BeginDisabled(p.pid <= 4);
                    if (dangerButton("Encerrar", ImVec2(64.0f * dpi, 22.0f * dpi))) {
                        app.pendingKillPid = p.pid;
                        app.pendingKillName = p.name;
                        app.openKillModal = true;
                    }
                    ImGui::EndDisabled();

                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            if (!inspectPath.empty()) app.inspectInXRay(inspectPath, true);
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();

    // Lower detail pane for selected process
    if (selected) {
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * dpi, 12.0f * dpi));
        if (ImGui::BeginChild("##ProcDetail", ImVec2(availW, detailH), ImGuiChildFlags_Borders)) {
            decorateCard(6.0f * dpi);
            ImGui::PushFont(app.fonts.semibold);
            ImGui::TextColored(palette::TextPrimary, "%s  (PID %u, PPID %u, %u threads)",
                               selected->name.c_str(), selected->pid, selected->parentPid, selected->threadCount);
            ImGui::PopFont();

            if (!selected->imagePath.empty()) {
                ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 12.0f * dpi,
                                         ImGui::GetWindowWidth() - 224.0f * dpi));
                if (secondaryButton("Abrir pasta", ImVec2(96.0f * dpi, 23.0f * dpi))) {
                    winpath::revealInExplorer(selected->imagePath);
                }
                ImGui::SameLine(0, 6.0f * dpi);
                if (primaryButton("Abrir Raio-X", ImVec2(104.0f * dpi, 23.0f * dpi))) {
                    app.inspectInXRay(selected->imagePath, true);
                }
            }

            ImGui::PushFont(app.fonts.monoSmall);
            ImGui::TextColored(palette::TextSecondary, "Imagem:  %s",
                               selected->imagePath.empty() ? "Sem permissão de leitura" : selected->imagePath.c_str());
            ImGui::TextColored(palette::TextMuted, "Comando: %s",
                               selected->commandLine.empty() ? "(indisponível ou processo protegido)" : text::clipEnd(selected->commandLine, 145).c_str());
            ImGui::PopFont();
            hairlineRule(4.0f * dpi);

            if (selected->connections.empty()) {
                ImGui::PushFont(app.fonts.smallText);
                ImGui::TextColored(palette::TextMuted, "Nenhuma conexão TCP/UDP aberta por este processo.");
                ImGui::PopFont();
            } else {
                constexpr ImGuiTableFlags kNetF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                if (ImGui::BeginTable("##ProcNetTbl", 4, kNetF, ImGui::GetContentRegionAvail())) {
                    ImGui::TableSetupScrollFreeze(0, 1);
                    ImGui::TableSetupColumn("Proto",  ImGuiTableColumnFlags_WidthFixed, 64.0f * dpi);
                    ImGui::TableSetupColumn("Local",  ImGuiTableColumnFlags_WidthStretch, 0.36f);
                    ImGui::TableSetupColumn("Remoto", ImGuiTableColumnFlags_WidthStretch, 0.36f);
                    ImGui::TableSetupColumn("Estado", ImGuiTableColumnFlags_WidthFixed, 120.0f * dpi);
                    ImGui::TableHeadersRow();
                    for (const auto& ep : selected->connections) {
                        ImGui::TableNextRow();
                        ImGui::PushFont(app.fonts.monoSmall);
                        ImGui::TableSetColumnIndex(0);
                        ImGui::TextColored(palette::TextMuted, "%s", ep.protocol.c_str());
                        ImGui::TableSetColumnIndex(1);
                        ImGui::TextColored(palette::TextSecondary, "%s:%u", ep.localAddr.c_str(), ep.localPort);
                        ImGui::TableSetColumnIndex(2);
                        ImGui::TextColored(ep.isExternal ? palette::BlueHover : palette::TextSecondary,
                                           ep.remotePort ? "%s:%u" : "%s", ep.remoteAddr.c_str(), ep.remotePort);
                        ImGui::TableSetColumnIndex(3);
                        ImGui::TextColored(ep.isExternal ? palette::Green : palette::TextMuted, "%s", ep.state.c_str());
                        ImGui::PopFont();
                    }
                    ImGui::EndTable();
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }
    ImGui::PopStyleColor();

    if (app.openKillModal) {
        ImGui::OpenPopup("Encerrar processo");
        app.openKillModal = false;
    }
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(410.0f * dpi, 0));
    if (ImGui::BeginPopupModal("Encerrar processo", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextWrapped("Deseja encerrar \"%s\" (PID %u)? Dados não salvos nesse programa serão perdidos.",
                           app.pendingKillName.c_str(), app.pendingKillPid);
        ImGui::PopFont();
        ImGui::Dummy(ImVec2(0, 10.0f * dpi));
        const float bw = 112.0f * dpi;
        ImGui::SetCursorPosX(ImGui::GetWindowWidth() - (bw * 2 + 24.0f * dpi));
        if (secondaryButton("Cancelar", ImVec2(bw, 29.0f * dpi))) ImGui::CloseCurrentPopup();
        ImGui::SameLine(0, 8.0f * dpi);
        if (dangerButton("Encerrar", ImVec2(bw, 29.0f * dpi))) {
            app.terminateProcess(app.pendingKillPid, app.pendingKillName);
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
}

} // namespace crivo::ui
