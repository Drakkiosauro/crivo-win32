// Dedicated 7-vector Windows persistence audit view with disable/remove and JSON backup rollback.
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

bool matchesSourceFilter(const PersistenceItem& it, int filter) {
    switch (filter) {
        case 1: return it.kind == PersistenceKind::RegistryRun || it.kind == PersistenceKind::RegistryRunOnce;
        case 2: return it.kind == PersistenceKind::StartupFolder;
        case 3: return it.kind == PersistenceKind::ScheduledTask;
        case 4: return it.kind == PersistenceKind::Service;
        case 5: return it.kind == PersistenceKind::Winlogon || it.kind == PersistenceKind::IfeoDebugger ||
                       it.kind == PersistenceKind::WmiSubscription;
        default: return true;
    }
}

} // namespace

void renderPersistence(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;
    const bool busy = app.isPersistenceBusy();

    ImGui::PushFont(app.fonts.title);
    ImGui::TextColored(palette::TextPrimary, "Persistência");
    ImGui::PopFont();

    const float runW = 148.0f * dpi;
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi, ImGui::GetCursorStartPos().x + availW - runW));
    ImGui::BeginDisabled(busy);
    if (primaryButton(busy ? "Auditando..." : "Auditar agora", ImVec2(runW, 30.0f * dpi))) {
        app.startPersistenceAudit();
    }
    ImGui::EndDisabled();

    ImGui::PushFont(app.fonts.smallText);
    ImGui::TextColored(palette::TextSecondary,
        "Run/RunOnce (32/64-bit), Startup (.lnk), Tarefas agendadas, Serviços, Winlogon, IFEO e WMI.");
    ImGui::PopFont();

    // Top sub-tabs: Entradas / Backups
    const auto& backups = app.persistenceBackups();
    char bTab[48]{};
    std::snprintf(bTab, sizeof(bTab), "Backups / Desfazer (%zu)", backups.size());
    const float th = 28.0f * dpi;
    if (chipButton("Entradas ativas", app.persSubTab == 0, palette::Blue, th)) app.persSubTab = 0;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton(bTab, app.persSubTab == 1, palette::AmberSoft, th)) {
        app.persSubTab = 1;
        app.refreshPersistenceBackups();
    }

    if (app.persSubTab == 1) {
        const float panH = std::max(260.0f * dpi, ImGui::GetContentRegionAvail().y);
        ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
        if (ImGui::BeginChild("##PersBkWrap", ImVec2(availW, panH), ImGuiChildFlags_Borders)) {
            if (backups.empty()) {
                ImGui::SetCursorPos(ImVec2(22.0f * dpi, 26.0f * dpi));
                ImGui::PushFont(app.fonts.smallText);
                ImGui::TextColored(palette::TextMuted, "Nenhum backup salvo. Quando você remove ou desativa uma entrada, o Crivo guarda uma cópia aqui.");
                ImGui::PopFont();
            } else {
                std::string restoreId, deleteId;
                constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                               ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                if (ImGui::BeginTable("##BkTbl", 5, kF, ImGui::GetContentRegionAvail())) {
                    ImGui::TableSetupScrollFreeze(0, 1);
                    ImGui::TableSetupColumn("Data",    ImGuiTableColumnFlags_WidthFixed, 134.0f * dpi);
                    ImGui::TableSetupColumn("Tipo",    ImGuiTableColumnFlags_WidthFixed, 118.0f * dpi);
                    ImGui::TableSetupColumn("Nome",    ImGuiTableColumnFlags_WidthStretch, 0.24f);
                    ImGui::TableSetupColumn("Valor original", ImGuiTableColumnFlags_WidthStretch, 0.50f);
                    ImGui::TableSetupColumn("Ações",   ImGuiTableColumnFlags_WidthFixed, 168.0f * dpi);
                    ImGui::TableHeadersRow();
                    for (size_t i = 0; i < backups.size(); ++i) {
                        const auto& b = backups[i];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(i));
                        ImGui::TableSetColumnIndex(0);
                        ImGui::PushFont(app.fonts.monoSmall);
                        ImGui::TextColored(palette::TextMuted, "%s", text::formatUnixTime(b.createdAtUnix).c_str());
                        ImGui::PopFont();
                        ImGui::TableSetColumnIndex(1);
                        ImGui::TextColored(palette::TextSecondary, "%s", b.sourceType.c_str());
                        ImGui::TableSetColumnIndex(2);
                        ImGui::TextUnformatted(b.name.c_str());
                        ImGui::TableSetColumnIndex(3);
                        ImGui::PushFont(app.fonts.monoSmall);
                        ImGui::TextColored(palette::TextSecondary, "%s", text::clipMiddle(b.valueData, 70).c_str());
                        ImGui::PopFont();
                        ImGui::TableSetColumnIndex(4);
                        if (primaryButton("Restaurar", ImVec2(80.0f * dpi, 23.0f * dpi))) restoreId = b.id;
                        ImGui::SameLine(0, 6.0f * dpi);
                        if (dangerButton("Apagar", ImVec2(66.0f * dpi, 23.0f * dpi))) deleteId = b.id;
                        ImGui::PopID();
                    }
                    ImGui::EndTable();
                }
                if (!restoreId.empty()) app.restorePersistenceBackup(restoreId);
                else if (!deleteId.empty()) app.deletePersistenceBackup(deleteId);
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
        ImGui::PopStyleColor();
        return;
    }

    // Source filters + search
    const float ch = 25.0f * dpi;
    if (chipButton("Todos", app.persSourceFilter == 0, palette::Blue, ch)) app.persSourceFilter = 0;
    ImGui::SameLine(0, 5.0f * dpi);
    if (chipButton("Run / RunOnce", app.persSourceFilter == 1, palette::Blue, ch)) app.persSourceFilter = 1;
    ImGui::SameLine(0, 5.0f * dpi);
    if (chipButton("Startup", app.persSourceFilter == 2, palette::Blue, ch)) app.persSourceFilter = 2;
    ImGui::SameLine(0, 5.0f * dpi);
    if (chipButton("Tarefas", app.persSourceFilter == 3, palette::Blue, ch)) app.persSourceFilter = 3;
    ImGui::SameLine(0, 5.0f * dpi);
    if (chipButton("Serviços", app.persSourceFilter == 4, palette::Blue, ch)) app.persSourceFilter = 4;
    ImGui::SameLine(0, 5.0f * dpi);
    if (chipButton("Winlogon / IFEO / WMI", app.persSourceFilter == 5, palette::Amber, ch)) app.persSourceFilter = 5;
    ImGui::SameLine(0, 12.0f * dpi);
    ImGui::PushFont(app.fonts.smallText);
    ImGui::Checkbox("Só alertas", &app.persOnlyFlagged);
    ImGui::PopFont();

    const float sw = std::min(220.0f * dpi, std::max(120.0f * dpi, ImGui::GetContentRegionAvail().x - 10.0f * dpi));
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 10.0f * dpi, ImGui::GetCursorStartPos().x + availW - sw));
    ImGui::SetNextItemWidth(sw);
    ImGui::InputTextWithHint("##PersQ", "Filtrar...", app.persSearchBuf, sizeof(app.persSearchBuf));

    const std::string q = text::toLowerAscii(text::trim(app.persSearchBuf));
    const float tblH = std::max(240.0f * dpi, ImGui::GetContentRegionAvail().y);

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    if (ImGui::BeginChild("##PersTblWrap", ImVec2(availW, tblH), ImGuiChildFlags_Borders)) {
        if (!app.hasPersistence()) {
            ImGui::SetCursorPos(ImVec2(24.0f * dpi, 28.0f * dpi));
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(busy ? palette::BlueHover : palette::TextSecondary,
                busy ? "Inspecionando Registro, Startup, Task Scheduler, SCM e WMI..."
                     : "Clique em \"Auditar agora\" para checar tudo o que inicia automaticamente com o Windows.");
            ImGui::PopFont();
        } else {
            const auto& items = app.persistenceItems();
            std::string inspectPath;
            int remediateIdx = -1;
            std::string isolateStartupPath;

            constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                           ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
            if (ImGui::BeginTable("##PersTbl", 6, kF, ImGui::GetContentRegionAvail())) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Status",  ImGuiTableColumnFlags_WidthFixed, 98.0f * dpi);
                ImGui::TableSetupColumn("Score",   ImGuiTableColumnFlags_WidthFixed, 50.0f * dpi);
                ImGui::TableSetupColumn("Vetor",   ImGuiTableColumnFlags_WidthFixed, 118.0f * dpi);
                ImGui::TableSetupColumn("Nome",    ImGuiTableColumnFlags_WidthStretch, 0.24f);
                ImGui::TableSetupColumn("Comando", ImGuiTableColumnFlags_WidthStretch, 0.42f);
                ImGui::TableSetupColumn("Ações",   ImGuiTableColumnFlags_WidthFixed, 148.0f * dpi);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < items.size(); ++i) {
                    const auto& it = items[i];
                    if (app.persOnlyFlagged && it.verdict == Verdict::Clean) continue;
                    if (!matchesSourceFilter(it, app.persSourceFilter)) continue;
                    if (!q.empty() &&
                        text::toLowerAscii(it.name).find(q) == std::string::npos &&
                        text::toLowerAscii(it.commandLine).find(q) == std::string::npos &&
                        text::toLowerAscii(it.location).find(q) == std::string::npos) continue;

                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));

                    ImGui::TableSetColumnIndex(0);
                    drawVerdictBadge(it.verdict, dpi);

                    ImGui::TableSetColumnIndex(1);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(scoreColor(it.riskScore), "%3d", it.riskScore);
                    ImGui::PopFont();

                    ImGui::TableSetColumnIndex(2);
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::TextSecondary, "%s", it.sourceType.c_str());
                    ImGui::PopFont();
                    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", it.location.c_str());

                    ImGui::TableSetColumnIndex(3);
                    ImGui::TextUnformatted(it.name.c_str());
                    if (!it.reason.empty()) {
                        ImGui::PushFont(app.fonts.smallText);
                        ImGui::TextColored(palette::TextMuted, "%s", text::clipEnd(it.reason, 52).c_str());
                        ImGui::PopFont();
                    }

                    ImGui::TableSetColumnIndex(4);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(palette::TextSecondary, "%s", text::clipMiddle(it.commandLine, 70).c_str());
                    ImGui::PopFont();
                    if (ImGui::IsItemHovered()) {
                        ImGui::BeginTooltip();
                        ImGui::PushTextWrapPos(520.0f * dpi);
                        ImGui::Text("Local: %s", it.location.c_str());
                        ImGui::Text("Comando: %s", it.commandLine.c_str());
                        if (!it.resolvedPath.empty()) ImGui::Text("Alvo: %s", it.resolvedPath.c_str());
                        if (!it.signerName.empty()) ImGui::Text("Editor: %s", it.signerName.c_str());
                        ImGui::PopTextWrapPos();
                        ImGui::EndTooltip();
                    }

                    ImGui::TableSetColumnIndex(5);
                    const float ah = 22.0f * dpi;
                    ImGui::BeginDisabled(!it.targetExists || it.resolvedPath.empty());
                    if (secondaryButton("Raio-X", ImVec2(58.0f * dpi, ah))) inspectPath = it.resolvedPath;
                    ImGui::EndDisabled();
                    ImGui::SameLine(0, 5.0f * dpi);
                    if (it.canRemediate) {
                        const bool isDisable = (it.kind == PersistenceKind::ScheduledTask || it.kind == PersistenceKind::Service);
                        if (dangerButton(isDisable ? "Desativar" : "Remover", ImVec2(72.0f * dpi, ah))) {
                            remediateIdx = static_cast<int>(i);
                        }
                    } else if (it.kind == PersistenceKind::StartupFolder && !it.startupFilePath.empty()) {
                        if (dangerButton("Isolar", ImVec2(72.0f * dpi, ah))) isolateStartupPath = it.startupFilePath;
                    }
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }

            if (!inspectPath.empty()) app.inspectInXRay(inspectPath, true);
            else if (remediateIdx >= 0) app.remediatePersistence(PersistenceItem(items[static_cast<size_t>(remediateIdx)]));
            else if (!isolateStartupPath.empty()) {
                if (app.quarantineRawFile(isolateStartupPath, "Atalho/arquivo da pasta Startup")) {
                    app.startPersistenceAudit();
                }
            }
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

} // namespace crivo::ui
