// Tabbed settings screen: General & CPU, Whitelist, External JSON rules, Online keys and Windows shell.
#include "ui/Views.hpp"

#include "core/Text.hpp"
#include "core/WinPath.hpp"
#include "ui/AppController.hpp"
#include "ui/ShellIntegration.hpp"
#include "ui/Theme.hpp"

#include <imgui.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <thread>

namespace crivo::ui {

namespace {

void renderGeneralTab(AppController& app, AppConfig& cfg, float availW, float dpi) {
    const bool busy = app.scanProgress().running;
    const float gap = 12.0f * dpi;
    const float leftW = availW * 0.62f;
    const float rightW = availW - leftW - gap;
    const float h = 340.0f * dpi;

    bool dirty = false;
    int threads = static_cast<int>(app.config().effectiveThreadCount());
    const int hw = std::max(2, static_cast<int>(std::thread::hardware_concurrency()));
    int maxMb = static_cast<int>(cfg.maxDeepScanSizeMb);

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(18.0f * dpi, 16.0f * dpi));
    if (ImGui::BeginChild("##SetGenL", ImVec2(leftW, h), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Motor e desempenho", app.fonts);
        hairlineRule(5.0f * dpi);

        ImGui::BeginDisabled(busy);
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextSecondary, "Threads do scanner (%d núcleos lógicos no PC)", hw);
        ImGui::PopFont();
        ImGui::SetNextItemWidth(270.0f * dpi);
        if (ImGui::SliderInt("##ThrSl", &threads, 1, std::max(hw, 16), "%d threads")) {
            cfg.maxThreads = static_cast<uint32_t>(threads);
            dirty = true;
        }

        ImGui::Dummy(ImVec2(0, 6.0f * dpi));
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextSecondary, "Sensibilidade do score");
        ImGui::PopFont();
        const float ch = 28.0f * dpi;
        if (chipButton("Conservador", cfg.sensitivity == Sensitivity::Conservative, palette::Blue, ch)) { cfg.sensitivity = Sensitivity::Conservative; dirty = true; }
        ImGui::SameLine(0, 6.0f * dpi);
        if (chipButton("Balanceado", cfg.sensitivity == Sensitivity::Balanced, palette::Blue, ch)) { cfg.sensitivity = Sensitivity::Balanced; dirty = true; }
        ImGui::SameLine(0, 6.0f * dpi);
        if (chipButton("Agressivo", cfg.sensitivity == Sensitivity::Aggressive, palette::Amber, ch)) { cfg.sensitivity = Sensitivity::Aggressive; dirty = true; }

        ImGui::PushFont(app.fonts.smallText);
        const char* hint = cfg.sensitivity == Sensitivity::Conservative
            ? "Pesos em 0.88x. Menos ruído para quem usa muitos utilitários e mods."
            : (cfg.sensitivity == Sensitivity::Balanced
                ? "Padrão (1.00x). Ferramentas puras de uso duplo ficam abaixo de 45."
                : "Pesos em 1.15x para cadeias combinadas. Ainda respeita o teto de uso duplo.");
        ImGui::TextColored(palette::TextMuted, "%s", hint);
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 6.0f * dpi));
        ImGui::SetNextItemWidth(270.0f * dpi);
        if (ImGui::SliderInt("Limite de leitura profunda", &maxMb, 8, 256, "%d MB")) {
            cfg.maxDeepScanSizeMb = static_cast<uint32_t>(maxMb);
            dirty = true;
        }

        ImGui::Dummy(ImVec2(0, 6.0f * dpi));
        ImGui::PushFont(app.fonts.smallText);
        if (ImGui::Checkbox("Pular strings em binários assinados por editores conhecidos (scans em massa)", &cfg.skipTrustedSignedInBulkScan)) dirty = true;
        if (ImGui::Checkbox("Usar cache SQLite3 (pula arquivos inalterados)", &cfg.useCache)) dirty = true;
        if (ImGui::Checkbox("Inspecionar executáveis e scripts dentro de arquivos .zip e .msi", &cfg.scanArchives)) dirty = true;
        if (ImGui::Checkbox("Varrer todas as extensões (mais lento)", &cfg.scanAllExtensions)) dirty = true;
        ImGui::PopFont();
        ImGui::EndDisabled();
    }
    ImGui::EndChild();

    ImGui::SameLine(0, gap);

    if (ImGui::BeginChild("##SetGenR", ImVec2(rightW, h), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Cache SQLite3 (WAL)", app.fonts);
        hairlineRule(5.0f * dpi);

        const auto& cs = app.cacheStats();
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextSecondary, "Arquivos memorizados");
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.metric);
        ImGui::TextColored(palette::TextPrimary, "%llu", static_cast<unsigned long long>(cs.entryCount));
        ImGui::PopFont();

        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextSecondary, "Espaço em disco: %s", text::formatBytes(cs.dbSizeBytes).c_str());
        ImGui::Dummy(ImVec2(0, 6.0f * dpi));
        ImGui::TextColored(palette::TextMuted, "Banco:");
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::TextWrapped("%s", app.cache().path().c_str());
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 6.0f * dpi));
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextMuted, "Configuração:");
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::TextWrapped("%s", app.config().path().c_str());
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 14.0f * dpi));
        if (secondaryButton("Atualizar", ImVec2(96.0f * dpi, 29.0f * dpi))) app.refreshCacheStats();
        ImGui::SameLine(0, 8.0f * dpi);
        ImGui::BeginDisabled(busy);
        if (dangerButton("Limpar cache", ImVec2(118.0f * dpi, 29.0f * dpi))) {
            if (app.cache().clear()) {
                app.refreshCacheStats();
                app.pushToast("Cache limpo.", ToastTone::Success);
            }
        }
        ImGui::EndDisabled();
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();

    if (dirty) app.config().update(cfg);
}

void renderWhitelistTab(AppController& app, AppConfig& cfg, float availW, float dpi) {
    const float gap = 12.0f * dpi;
    const float halfW = (availW - gap) * 0.5f;
    const float h = std::max(300.0f * dpi, ImGui::GetContentRegionAvail().y);

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16.0f * dpi, 14.0f * dpi));

    if (ImGui::BeginChild("##WlHashes", ImVec2(halfW, h), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Whitelist por SHA-256", app.fonts);
        hairlineRule(4.0f * dpi);

        const float addW = 86.0f * dpi, lblW = 110.0f * dpi;
        const float inW = std::max(80.0f * dpi, ImGui::GetContentRegionAvail().x - addW - lblW - 14.0f * dpi);
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::SetNextItemWidth(inW);
        ImGui::InputTextWithHint("##HIn", "SHA-256 (64 hex)", app.wlHashBuf, sizeof(app.wlHashBuf));
        ImGui::PopFont();
        ImGui::SameLine(0, 6.0f * dpi);
        ImGui::SetNextItemWidth(lblW);
        ImGui::InputTextWithHint("##HLbl", "Nome", app.wlHashLabelBuf, sizeof(app.wlHashLabelBuf));
        ImGui::SameLine(0, 6.0f * dpi);
        if (primaryButton("Adicionar", ImVec2(addW, 0))) {
            if (app.whitelistHash(app.wlHashBuf, app.wlHashLabelBuf)) {
                app.wlHashBuf[0] = '\0';
                app.wlHashLabelBuf[0] = '\0';
                cfg = app.config().snapshot();
            }
        }

        ImGui::Dummy(ImVec2(0, 4.0f * dpi));
        if (cfg.whitelistedHashes.empty()) {
            ImGui::TextColored(palette::TextMuted, "Nenhum hash cadastrado.");
        } else {
            std::string rem;
            constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                           ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
            if (ImGui::BeginTable("##WlHT", 3, kF, ImGui::GetContentRegionAvail())) {
                ImGui::TableSetupColumn("Nome",    ImGuiTableColumnFlags_WidthFixed, 118.0f * dpi);
                ImGui::TableSetupColumn("SHA-256", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("",        ImGuiTableColumnFlags_WidthFixed, 76.0f * dpi);
                ImGui::TableHeadersRow();
                for (size_t i = 0; i < cfg.whitelistedHashes.size(); ++i) {
                    const auto& e = cfg.whitelistedHashes[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextUnformatted(e.label.empty() ? "-" : e.label.c_str());
                    ImGui::TableSetColumnIndex(1);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(palette::TextSecondary, "%s", e.sha256.c_str());
                    ImGui::PopFont();
                    ImGui::TableSetColumnIndex(2);
                    if (dangerButton("Remover", ImVec2(68.0f * dpi, 22.0f * dpi))) rem = e.sha256;
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            if (!rem.empty()) {
                app.config().removeWhitelistHash(rem);
                app.pushToast("Hash removido.", ToastTone::Info);
            }
        }
    }
    ImGui::EndChild();

    ImGui::SameLine(0, gap);

    if (ImGui::BeginChild("##WlFolders", ImVec2(halfW, h), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Whitelist por pasta", app.fonts);
        hairlineRule(4.0f * dpi);

        const float bw = 84.0f * dpi, aw = 86.0f * dpi;
        const float inW = std::max(80.0f * dpi, ImGui::GetContentRegionAvail().x - bw - aw - 14.0f * dpi);
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::SetNextItemWidth(inW);
        ImGui::InputTextWithHint("##FIn", "C:\\Pasta\\Confiavel", app.wlFolderBuf, sizeof(app.wlFolderBuf));
        ImGui::PopFont();
        ImGui::SameLine(0, 6.0f * dpi);
        if (secondaryButton("Procurar", ImVec2(bw, 0))) {
            const std::string picked = app.pickFolder("Escolher pasta confiável");
            if (!picked.empty()) std::snprintf(app.wlFolderBuf, sizeof(app.wlFolderBuf), "%s", picked.c_str());
        }
        ImGui::SameLine(0, 6.0f * dpi);
        if (primaryButton("Adicionar##F", ImVec2(aw, 0))) {
            if (app.whitelistFolder(app.wlFolderBuf)) {
                app.wlFolderBuf[0] = '\0';
                cfg = app.config().snapshot();
            }
        }

        ImGui::Dummy(ImVec2(0, 4.0f * dpi));
        if (cfg.whitelistedFolders.empty()) {
            ImGui::TextColored(palette::TextMuted, "Nenhuma pasta excluída.");
        } else {
            std::string rem;
            constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                           ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
            if (ImGui::BeginTable("##WlFT", 2, kF, ImGui::GetContentRegionAvail())) {
                ImGui::TableSetupColumn("Caminho", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("",        ImGuiTableColumnFlags_WidthFixed, 76.0f * dpi);
                ImGui::TableHeadersRow();
                for (size_t i = 0; i < cfg.whitelistedFolders.size(); ++i) {
                    const auto& f = cfg.whitelistedFolders[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TableSetColumnIndex(0);
                    ImGui::PushFont(app.fonts.monoSmall);
                    ImGui::TextColored(palette::TextSecondary, "%s", f.path.c_str());
                    ImGui::PopFont();
                    ImGui::TableSetColumnIndex(1);
                    if (dangerButton("Remover", ImVec2(68.0f * dpi, 22.0f * dpi))) rem = f.path;
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            if (!rem.empty()) {
                app.config().removeWhitelistFolder(rem);
                app.pushToast("Pasta removida.", ToastTone::Info);
            }
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void renderRulesTab(AppController& app, float availW, float dpi) {
    const float h = std::max(300.0f * dpi, ImGui::GetContentRegionAvail().y);
    const auto list = app.rules().listRules();
    const auto st = app.rules().stats();

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(18.0f * dpi, 14.0f * dpi));
    if (ImGui::BeginChild("##RulesCard", ImVec2(availW, h), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Regras externas (JSON / YARA-lite)", app.fonts);
        ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 12.0f * dpi, ImGui::GetWindowWidth() - 252.0f * dpi));
        if (secondaryButton("Abrir pasta", ImVec2(108.0f * dpi, 26.0f * dpi))) {
            winpath::openUrl(app.rules().directory());
        }
        ImGui::SameLine(0, 6.0f * dpi);
        if (primaryButton("Recarregar", ImVec2(114.0f * dpi, 26.0f * dpi))) {
            app.reloadRules();
        }

        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::TextColored(palette::TextMuted, "Pasta: %s  |  %zu arquivo(s)  |  %zu regra(s) ativa(s)",
                           app.rules().directory().c_str(), st.filesLoaded, st.rulesActive);
        ImGui::PopFont();
        for (const auto& err : st.errors) {
            ImGui::TextColored(palette::Amber, "Aviso: %s", err.c_str());
        }
        hairlineRule(5.0f * dpi);

        constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                       ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
        if (ImGui::BeginTable("##RulesTbl", 6, kF, ImGui::GetContentRegionAvail())) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("ID",      ImGuiTableColumnFlags_WidthFixed, 146.0f * dpi);
            ImGui::TableSetupColumn("Família", ImGuiTableColumnFlags_WidthFixed, 120.0f * dpi);
            ImGui::TableSetupColumn("Peso",    ImGuiTableColumnFlags_WidthFixed, 56.0f * dpi);
            ImGui::TableSetupColumn("Regra",   ImGuiTableColumnFlags_WidthStretch, 0.35f);
            ImGui::TableSetupColumn("Condição",ImGuiTableColumnFlags_WidthFixed, 100.0f * dpi);
            ImGui::TableSetupColumn("Arquivo", ImGuiTableColumnFlags_WidthStretch, 0.22f);
            ImGui::TableHeadersRow();
            for (const auto& r : list) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::BlueHover, "%s", r.id.c_str());
                ImGui::PopFont();
                ImGui::TableSetColumnIndex(1);
                drawBadge(r.family.c_str(), palette::AmberSoft, dpi, 0.12f);
                ImGui::TableSetColumnIndex(2);
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::Amber, "+%d", r.weight);
                ImGui::PopFont();
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(r.name.c_str());
                if (ImGui::IsItemHovered() && !r.description.empty()) ImGui::SetTooltip("%s", r.description.c_str());
                ImGui::TableSetColumnIndex(4);
                ImGui::PushFont(app.fonts.monoSmall);
                ImGui::TextColored(palette::TextSecondary, "%u de %zu", r.minMatches, r.termCount);
                ImGui::TableSetColumnIndex(5);
                ImGui::TextColored(palette::TextMuted, "%s", r.sourceFile.c_str());
                ImGui::PopFont();
            }
            ImGui::EndTable();
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void renderOnlineTab(AppController& app, AppConfig& cfg, float availW, float dpi) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f * dpi, 18.0f * dpi));
    if (ImGui::BeginChild("##OnlineCard", ImVec2(availW, 290.0f * dpi), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Consultas de hash sob demanda", app.fonts);
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextSecondary,
            "As chaves ficam salvas apenas no seu config.json local. O Crivo nunca envia arquivos para a internet, só o SHA-256 quando você clica no botão do Raio-X.");
        ImGui::PopFont();
        hairlineRule(6.0f * dpi);

        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextPrimary, "VirusTotal v3 API Key");
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::SetNextItemWidth(std::min(520.0f * dpi, availW - 44.0f * dpi));
        ImGui::InputTextWithHint("##VtKey", "Cole sua chave gratuita do VirusTotal", app.vtKeyBuf, sizeof(app.vtKeyBuf), ImGuiInputTextFlags_Password);
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 8.0f * dpi));
        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextPrimary, "MalwareBazaar Auth-Key (opcional)");
        ImGui::PopFont();
        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::SetNextItemWidth(std::min(520.0f * dpi, availW - 44.0f * dpi));
        ImGui::InputTextWithHint("##MbKey", "Opcional - necessária se a API pedir Auth-Key", app.mbKeyBuf, sizeof(app.mbKeyBuf), ImGuiInputTextFlags_Password);
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 12.0f * dpi));
        if (primaryButton("Salvar chaves", ImVec2(140.0f * dpi, 31.0f * dpi))) {
            cfg.virusTotalApiKey = app.vtKeyBuf;
            cfg.malwareBazaarApiKey = app.mbKeyBuf;
            app.config().update(cfg);
            app.pushToast("Chaves salvas localmente.", ToastTone::Success);
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void renderWindowsTab(AppController& app, AppConfig& cfg, float availW, float dpi) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f * dpi, 18.0f * dpi));
    if (ImGui::BeginChild("##WinCard", ImVec2(availW, 290.0f * dpi), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Integração com o Windows", app.fonts);
        hairlineRule(6.0f * dpi);

        bool dirty = false;
        auto optRow = [&](const char* id, const char* title, const char* desc, bool* val) -> bool {
            ImGui::BeginGroup();
            ImGui::PushFont(app.fonts.semibold);
            ImGui::TextColored(palette::TextPrimary, "%s", title);
            ImGui::PopFont();
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(palette::TextMuted, "%s", desc);
            ImGui::PopFont();
            ImGui::EndGroup();
            ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi, ImGui::GetWindowWidth() - 58.0f * dpi));
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 6.0f * dpi);
            return toggleSwitch(id, val, dpi);
        };

        bool wd = app.isWatchdogRunning();
        if (optRow("##SetWd", "Monitor de pastas em tempo real",
                   "Vigia Downloads, Desktop, Temp e Startup enquanto o Crivo estiver aberto.", &wd)) {
            app.setWatchdog(wd);
            cfg.watchdogEnabled = wd;
        }
        hairlineRule(6.0f * dpi);

        if (optRow("##SetTray", "Minimizar para a bandeja do sistema",
                   "Com o monitor ativo, fechar ou minimizar mantém o Crivo perto do relógio.", &cfg.minimizeToTray)) {
            dirty = true;
        }
        hairlineRule(6.0f * dpi);

        if (optRow("##SetNotif", "Notificações na bandeja do Windows",
                   "Mostra um aviso quando o monitor detectar algo com score >= 50.", &cfg.trayNotifications)) {
            dirty = true;
        }
        hairlineRule(6.0f * dpi);

        bool ctx = app.contextMenuInstalled;
        if (optRow("##SetCtx", "Menu de contexto \"Analisar com Crivo\" no Explorer",
                   "Adiciona opção no clique direito de qualquer arquivo (salvo em HKCU, sem pedir Admin).", &ctx)) {
            std::string err;
            if (shell::setContextMenuRegistered(ctx, &err)) {
                app.contextMenuInstalled = shell::isContextMenuRegistered();
                app.pushToast(app.contextMenuInstalled ? "Atalho adicionado ao Explorer." : "Atalho removido do Explorer.", ToastTone::Success);
            } else {
                app.pushToast(err, ToastTone::Error);
            }
        }

        if (dirty) app.config().update(cfg);
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

} // namespace

void renderSettings(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;
    AppConfig cfg = app.config().snapshot();

    ImGui::PushFont(app.fonts.title);
    ImGui::TextColored(palette::TextPrimary, "Configurações");
    ImGui::PopFont();
    ImGui::PushFont(app.fonts.smallText);
    ImGui::TextColored(palette::TextSecondary, "Ajustes do motor, exclusões confiáveis, regras JSON externas e atalhos do sistema.");
    ImGui::PopFont();

    const float th = 29.0f * dpi;
    if (chipButton("Geral e CPU", app.settingsSubTab == 0, palette::Blue, th)) app.settingsSubTab = 0;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Whitelist", app.settingsSubTab == 1, palette::Blue, th)) app.settingsSubTab = 1;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Regras JSON", app.settingsSubTab == 2, palette::Blue, th)) app.settingsSubTab = 2;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Consultas online", app.settingsSubTab == 3, palette::Blue, th)) app.settingsSubTab = 3;
    ImGui::SameLine(0, 6.0f * dpi);
    if (chipButton("Windows e bandeja", app.settingsSubTab == 4, palette::Blue, th)) {
        app.contextMenuInstalled = shell::isContextMenuRegistered();
        app.settingsSubTab = 4;
    }

    switch (app.settingsSubTab) {
        case 0: renderGeneralTab(app, cfg, availW, dpi); break;
        case 1: renderWhitelistTab(app, cfg, availW, dpi); break;
        case 2: renderRulesTab(app, availW, dpi); break;
        case 3: renderOnlineTab(app, cfg, availW, dpi); break;
        case 4: renderWindowsTab(app, cfg, availW, dpi); break;
    }
}

} // namespace crivo::ui
