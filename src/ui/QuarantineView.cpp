// Quarantine vault view with generated empty-state artwork and expandable evidence drawer.
#include "ui/Views.hpp"

#include "core/Text.hpp"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"

#include <imgui.h>

#include <algorithm>
#include <cmath>
#include <string>

namespace crivo::ui {

void renderQuarantine(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;
    const auto entries = app.quarantine().list();

    ImGui::PushFont(app.fonts.title);
    ImGui::TextColored(palette::TextPrimary, "Quarentena");
    ImGui::PopFont();

    const float refW = 112.0f * dpi;
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi, ImGui::GetCursorStartPos().x + availW - refW));
    if (secondaryButton("Atualizar", ImVec2(refW, 30.0f * dpi))) {
        app.quarantine().refresh();
    }

    ImGui::PushFont(app.fonts.smallText);
    ImGui::TextColored(palette::TextSecondary,
        "Arquivos isolados em contêiner .crv com XOR aleatório (inexecutáveis). A restauração valida o SHA-256 original.");
    ImGui::PopFont();

    ImGui::PushFont(app.fonts.monoSmall);
    ImGui::TextColored(palette::TextMuted, "Cofre: %s  |  %zu item(ns)  |  %s",
                       app.quarantine().directory().c_str(), entries.size(),
                       text::formatBytes(app.quarantine().totalBytes()).c_str());
    ImGui::PopFont();

    const float remH = std::max(280.0f * dpi, ImGui::GetContentRegionAvail().y);

    if (entries.empty()) {
        const ImVec2 p0 = ImGui::GetCursorScreenPos();
        const ImVec2 p1(p0.x + availW, p0.y + remH);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->AddRectFilled(p0, p1, palette::u32(palette::BgSurface), 8.0f * dpi);
        dl->AddRect(p0, p1, palette::u32(palette::Border), 8.0f * dpi, 0, 1.0f);

        const float cx = (p0.x + p1.x) * 0.5f;
        const float cy = (p0.y + p1.y) * 0.5f - 18.0f * dpi;
        float ty = cy;
        if (app.textures.vaultEmpty.valid()) {
            const float sz = std::round(std::min(190.0f * dpi, remH * 0.48f));
            const float topY = cy - sz * 0.68f;
            dl->AddImage(reinterpret_cast<ImTextureID>(app.textures.vaultEmpty.srv),
                         ImVec2(cx - sz * 0.5f, topY),
                         ImVec2(cx + sz * 0.5f, topY + sz));
            ty = topY + sz + 16.0f * dpi;
        }

        const char* t1 = "Cofre vazio";
        const char* t2 = "Nenhum arquivo foi isolado. Itens enviados do Scanner ou Raio-X ficam guardados aqui.";
        ImGui::PushFont(app.fonts.title);
        const ImVec2 s1 = ImGui::CalcTextSize(t1);
        ImGui::SetCursorScreenPos(ImVec2(cx - s1.x * 0.5f, ty));
        ImGui::TextColored(palette::TextPrimary, "%s", t1);
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.smallText);
        const ImVec2 s2 = ImGui::CalcTextSize(t2);
        ImGui::SetCursorScreenPos(ImVec2(cx - s2.x * 0.5f, ty + 28.0f * dpi));
        ImGui::TextColored(palette::TextSecondary, "%s", t2);
        ImGui::PopFont();

        ImGui::SetCursorScreenPos(p0);
        ImGui::Dummy(ImVec2(availW, remH));
        return;
    }

    const QuarantineEntry* sel = nullptr;
    for (const auto& e : entries) {
        if (e.id == app.selectedQuarantineId) { sel = &e; break; }
    }
    const float drawerH = sel ? 164.0f * dpi : 0.0f;
    const float listH = std::max(180.0f * dpi, remH - (sel ? (drawerH + 10.0f * dpi) : 0.0f));

    std::string restoreId, restoreTrustId;

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    if (ImGui::BeginChild("##QuarList", ImVec2(availW, listH), ImGuiChildFlags_Borders)) {
        constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                       ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
        if (ImGui::BeginTable("##QTbl", 6, kF, ImGui::GetContentRegionAvail())) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Arquivo",  ImGuiTableColumnFlags_WidthStretch, 0.20f);
            ImGui::TableSetupColumn("Origem",   ImGuiTableColumnFlags_WidthStretch, 0.34f);
            ImGui::TableSetupColumn("Data",     ImGuiTableColumnFlags_WidthFixed, 134.0f * dpi);
            ImGui::TableSetupColumn("Status",   ImGuiTableColumnFlags_WidthFixed, 100.0f * dpi);
            ImGui::TableSetupColumn("Tamanho",  ImGuiTableColumnFlags_WidthFixed, 82.0f * dpi);
            ImGui::TableSetupColumn("Ações",    ImGuiTableColumnFlags_WidthFixed, 166.0f * dpi);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < entries.size(); ++i) {
                const auto& e = entries[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(i));

                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable(e.originalName.c_str(), app.selectedQuarantineId == e.id,
                                      ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
                    app.selectedQuarantineId = e.id;
                    sel = &e;
                }

                ImGui::TableSetColumnIndex(1);
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::TextSecondary, "%s", text::clipMiddle(e.originalPath, 62).c_str());
                ImGui::PopFont();

                ImGui::TableSetColumnIndex(2);
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::TextMuted, "%s", text::formatUnixTime(e.quarantinedAtUnix).c_str());
                ImGui::PopFont();

                ImGui::TableSetColumnIndex(3);
                drawVerdictBadge(e.verdict, dpi);

                ImGui::TableSetColumnIndex(4);
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::TextSecondary, "%s", text::formatBytes(e.fileSize).c_str());
                ImGui::PopFont();

                ImGui::TableSetColumnIndex(5);
                if (secondaryButton("Restaurar", ImVec2(78.0f * dpi, 22.0f * dpi))) restoreId = e.id;
                ImGui::SameLine(0, 6.0f * dpi);
                if (dangerButton("Excluir", ImVec2(66.0f * dpi, 22.0f * dpi))) {
                    app.pendingDelQuarId = e.id;
                    app.pendingDelQuarName = e.originalName;
                    app.openDelQuarModal = true;
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();

    if (sel) {
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * dpi, 12.0f * dpi));
        if (ImGui::BeginChild("##QuarDetail", ImVec2(availW, drawerH), ImGuiChildFlags_Borders)) {
            decorateCard(6.0f * dpi);
            ImGui::PushFont(app.fonts.semibold);
            ImGui::TextColored(palette::TextPrimary, "%s  (score %d/100 - %s)",
                               sel->originalName.c_str(), sel->riskScore, sel->classification.c_str());
            ImGui::PopFont();
            ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 12.0f * dpi, ImGui::GetWindowWidth() - 190.0f * dpi));
            if (primaryButton("Restaurar e confiar", ImVec2(170.0f * dpi, 24.0f * dpi))) {
                restoreTrustId = sel->id;
            }
            ImGui::PushFont(app.fonts.monoSmall);
            ImGui::TextColored(palette::TextSecondary, "SHA-256: %s", sel->sha256.c_str());
            ImGui::TextColored(palette::TextMuted, "Motivo:  %s", sel->reason.c_str());
            ImGui::PopFont();
            if (!sel->evidences.empty()) {
                hairlineRule(4.0f * dpi);
                ImGui::PushFont(app.fonts.smallText);
                for (size_t i = 0; i < std::min<size_t>(sel->evidences.size(), 4); ++i) {
                    const auto& ev = sel->evidences[i];
                    ImGui::TextColored(palette::TextSecondary, "[%s] %s - %s",
                                       ev.ruleId.c_str(), ev.title.c_str(), text::clipEnd(ev.detail, 90).c_str());
                }
                ImGui::PopFont();
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }
    ImGui::PopStyleColor();

    if (!restoreId.empty()) app.restoreQuarantined(restoreId, false);
    else if (!restoreTrustId.empty()) app.restoreQuarantined(restoreTrustId, true);

    if (app.openDelQuarModal) {
        ImGui::OpenPopup("Excluir permanentemente");
        app.openDelQuarModal = false;
    }
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(420.0f * dpi, 0));
    if (ImGui::BeginPopupModal("Excluir permanentemente", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextWrapped("Apagar \"%s\" de forma definitiva? Não dá para desfazer depois.", app.pendingDelQuarName.c_str());
        ImGui::PopFont();
        ImGui::Dummy(ImVec2(0, 10.0f * dpi));
        const float bw = 112.0f * dpi;
        ImGui::SetCursorPosX(ImGui::GetWindowWidth() - (bw * 2 + 24.0f * dpi));
        if (secondaryButton("Cancelar", ImVec2(bw, 29.0f * dpi))) ImGui::CloseCurrentPopup();
        ImGui::SameLine(0, 8.0f * dpi);
        if (dangerButton("Excluir", ImVec2(bw, 29.0f * dpi))) {
            app.deleteQuarantined(app.pendingDelQuarId);
            app.pendingDelQuarId.clear();
            app.pendingDelQuarName.clear();
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
}

} // namespace crivo::ui
