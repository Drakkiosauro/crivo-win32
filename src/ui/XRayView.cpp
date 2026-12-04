// Deep file inspection screen with generated artwork drop zone, radial gauge, MOTW, online hash lookup and entropy heatmap.
#include "ui/Views.hpp"

#include "core/Text.hpp"
#include "core/WinPath.hpp"
#include "ui/AppController.hpp"
#include "ui/Theme.hpp"

#include <imgui.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>

namespace crivo::ui {

namespace {

void dashedBorder(ImDrawList* dl, const ImVec2& a, const ImVec2& b, ImU32 col) {
    auto line = [&](ImVec2 p0, ImVec2 p1) {
        const float dx = p1.x - p0.x, dy = p1.y - p0.y;
        const float len = std::hypot(dx, dy);
        if (len < 1.0f) return;
        const float ux = dx / len, uy = dy / len;
        for (float d = 0; d < len; d += 12.0f) {
            const float e = std::min(d + 7.0f, len);
            dl->AddLine(ImVec2(p0.x + ux * d, p0.y + uy * d), ImVec2(p0.x + ux * e, p0.y + uy * e), col, 1.0f);
        }
    };
    line(a, ImVec2(b.x, a.y));
    line(ImVec2(b.x, a.y), b);
    line(b, ImVec2(a.x, b.y));
    line(ImVec2(a.x, b.y), a);
}

void kvLine(const char* label, const std::string& val, bool mono, const ImVec4& col, const Fonts& fonts, float colW) {
    ImGui::PushFont(fonts.smallText);
    ImGui::TextColored(palette::TextMuted, "%s", label);
    ImGui::PopFont();
    ImGui::SameLine(colW);
    ImGui::PushFont(mono ? fonts.monoSmall : fonts.smallText);
    ImGui::PushStyleColor(ImGuiCol_Text, col);
    ImGui::TextWrapped("%s", val.c_str());
    ImGui::PopStyleColor();
    ImGui::PopFont();
}

ImVec4 signalColor(SignalClass sc, int w) {
    if (sc == SignalClass::BenignMitigator || w < 0) return palette::Green;
    if (sc == SignalClass::AntiFalsePositiveCap) return palette::BlueHover;
    if (sc == SignalClass::MaliciousIntent) return palette::Red;
    if (sc == SignalClass::PersistenceOrDropper) return palette::Amber;
    return palette::AmberSoft;
}

void renderEmptyDropZone(AppController& app, float availW, float dpi) {
    const float dropH = std::max(380.0f * dpi, ImGui::GetContentRegionAvail().y - 6.0f * dpi);
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 p1(p0.x + availW, p0.y + dropH);
    ImDrawList* dl = ImGui::GetWindowDrawList();

    dl->AddRectFilled(p0, p1, palette::u32(palette::BgSurface), 8.0f * dpi);
    dashedBorder(dl, ImVec2(p0.x + 12.0f * dpi, p0.y + 12.0f * dpi),
                 ImVec2(p1.x - 12.0f * dpi, p1.y - 12.0f * dpi), palette::u32(palette::BorderStrong));

    const float cx = (p0.x + p1.x) * 0.5f;
    const float cy = (p0.y + p1.y) * 0.5f - 18.0f * dpi;

    float textBaseY = cy + 16.0f * dpi;
    if (app.textures.xrayDrop.valid()) {
        const float imgSz = std::round(std::min(210.0f * dpi, dropH * 0.48f));
        const ImVec2 ip0(cx - imgSz * 0.5f, cy - imgSz * 0.68f);
        dl->AddImage(reinterpret_cast<ImTextureID>(app.textures.xrayDrop.srv),
                     ip0, ImVec2(ip0.x + imgSz, ip0.y + imgSz));
        textBaseY = ip0.y + imgSz + 16.0f * dpi;
    } else {
        drawIcon(dl, Icon::XRay, ImVec2(cx, cy - 36.0f * dpi), 36.0f * dpi, palette::u32(palette::TextMuted), 1.5f);
    }

    const char* t1 = "Arraste um arquivo para cá";
    const char* t2 = "Aceita .exe, .dll, .sys, scripts (.ps1, .bat, .vbs, .js, .hta, .py) e pacotes (.zip, .msi)";

    ImGui::PushFont(app.fonts.title);
    const ImVec2 s1 = ImGui::CalcTextSize(t1);
    ImGui::SetCursorScreenPos(ImVec2(cx - s1.x * 0.5f, textBaseY));
    ImGui::TextColored(palette::TextPrimary, "%s", t1);
    ImGui::PopFont();

    ImGui::PushFont(app.fonts.smallText);
    const ImVec2 s2 = ImGui::CalcTextSize(t2);
    ImGui::SetCursorScreenPos(ImVec2(cx - s2.x * 0.5f, textBaseY + 30.0f * dpi));
    ImGui::TextColored(palette::TextSecondary, "%s", t2);
    ImGui::PopFont();

    const float bw = 188.0f * dpi;
    ImGui::SetCursorScreenPos(ImVec2(cx - bw * 0.5f, textBaseY + 62.0f * dpi));
    if (primaryButton("Escolher arquivo", ImVec2(bw, 34.0f * dpi))) {
        const std::string picked = app.pickFile("Escolha um arquivo para inspecionar");
        if (!picked.empty()) app.inspectInXRay(picked, false);
    }

    ImGui::SetCursorScreenPos(p0);
    ImGui::Dummy(ImVec2(availW, dropH));
}

void renderLookupBadge(const OnlineLookupResult& lr, float dpi, const Fonts& fonts) {
    if (!lr.completed) return;
    ImGui::SameLine(0, 8.0f * dpi);
    if (lr.hasError) {
        drawBadge((lr.provider + ": aviso").c_str(), palette::Amber, dpi, 0.14f);
    } else if (!lr.found) {
        drawBadge((lr.provider + ": desconhecido").c_str(), palette::TextSecondary, dpi, 0.12f);
    } else if (lr.positives > 0) {
        char buf[64]{};
        if (lr.provider == "VirusTotal") std::snprintf(buf, sizeof(buf), "VT: %d/%d", lr.positives, lr.totalEngines);
        else std::snprintf(buf, sizeof(buf), "MB: %s", lr.signatureFamily.c_str());
        drawBadge(buf, palette::Red, dpi, 0.18f);
    } else {
        char buf[48]{};
        std::snprintf(buf, sizeof(buf), "VT: 0/%d", lr.totalEngines);
        drawBadge(buf, palette::Green, dpi, 0.15f);
    }
    if (ImGui::IsItemHovered()) {
        ImGui::BeginTooltip();
        ImGui::PushFont(fonts.smallText);
        ImGui::Text("%s: %s", lr.provider.c_str(), lr.detail.c_str());
        if (!lr.firstSeen.empty()) ImGui::Text("Visto em: %s", lr.firstSeen.c_str());
        if (!lr.tags.empty()) ImGui::Text("Tags: %s", text::joinPreview(lr.tags, 8).c_str());
        ImGui::TextColored(palette::BlueHover, "Clique para abrir no navegador");
        ImGui::PopFont();
        ImGui::EndTooltip();
    }
    if (ImGui::IsItemClicked() && !lr.webUrl.empty()) {
        winpath::openUrl(lr.webUrl);
    }
}

void renderForensicTabs(AppController& app, const AnalysisResult& r, float availW, float dpi) {
    const float tabsH = std::max(270.0f * dpi, ImGui::GetContentRegionAvail().y);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(15.0f * dpi, 11.0f * dpi));
    if (ImGui::BeginChild("##XRayTabs", ImVec2(availW, tabsH), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        if (ImGui::BeginTabBar("##XRayTabBar")) {
            char tEv[64]{}, tSec[64]{}, tIat[64]{}, tIoc[64]{}, tExtra[64]{};
            std::snprintf(tEv, sizeof(tEv), "Evidências (%zu)###Ev", r.evidences.size());
            std::snprintf(tSec, sizeof(tSec), "Seções e entropia (%zu)###Sec", r.pe.sections.size());
            std::snprintf(tIat, sizeof(tIat), "Imports (%zu)###Iat", r.pe.imports.size());
            std::snprintf(tIoc, sizeof(tIoc), "Strings e IOCs (%zu)###Ioc", r.strings.iocs.size());

            // 1. Evidencias
            if (ImGui::BeginTabItem(tEv)) {
                ImGui::Dummy(ImVec2(0, 4.0f * dpi));
                if (r.evidences.empty()) {
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::Green, "Nenhuma regra de risco disparou para este arquivo.");
                    ImGui::PopFont();
                } else {
                    constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                                   ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                    if (ImGui::BeginTable("##EvTbl", 5, kF, ImGui::GetContentRegionAvail())) {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("Peso",      ImGuiTableColumnFlags_WidthFixed, 64.0f * dpi);
                        ImGui::TableSetupColumn("Regra",     ImGuiTableColumnFlags_WidthFixed, 128.0f * dpi);
                        ImGui::TableSetupColumn("Categoria", ImGuiTableColumnFlags_WidthFixed, 118.0f * dpi);
                        ImGui::TableSetupColumn("Indicador", ImGuiTableColumnFlags_WidthStretch, 0.38f);
                        ImGui::TableSetupColumn("Detalhe",   ImGuiTableColumnFlags_WidthStretch, 0.62f);
                        ImGui::TableHeadersRow();
                        for (const auto& ev : r.evidences) {
                            ImGui::TableNextRow();
                            ImGui::TableSetColumnIndex(0);
                            char wb[16]{};
                            if (ev.signalClass == SignalClass::AntiFalsePositiveCap) std::snprintf(wb, sizeof(wb), "TETO");
                            else if (ev.weight > 0) std::snprintf(wb, sizeof(wb), "+%d", ev.weight);
                            else if (ev.weight < 0) std::snprintf(wb, sizeof(wb), "%d", ev.weight);
                            else std::snprintf(wb, sizeof(wb), "INFO");
                            ImGui::PushFont(app.fonts.monoSmall);
                            drawBadge(wb, signalColor(ev.signalClass, ev.weight), dpi, 0.16f);
                            ImGui::PopFont();

                            ImGui::TableSetColumnIndex(1);
                            ImGui::PushFont(app.fonts.monoSmall);
                            ImGui::TextColored(palette::TextMuted, "%s", ev.ruleId.c_str());
                            ImGui::PopFont();

                            ImGui::TableSetColumnIndex(2);
                            ImGui::PushFont(app.fonts.smallText);
                            ImGui::TextColored(palette::TextSecondary, "%s", ev.category.c_str());
                            ImGui::PopFont();

                            ImGui::TableSetColumnIndex(3);
                            ImGui::TextWrapped("%s", ev.title.c_str());

                            ImGui::TableSetColumnIndex(4);
                            ImGui::PushFont(app.fonts.monoSmall);
                            ImGui::PushStyleColor(ImGuiCol_Text, palette::TextSecondary);
                            ImGui::TextWrapped("%s", ev.detail.c_str());
                            ImGui::PopStyleColor();
                            ImGui::PopFont();
                        }
                        ImGui::EndTable();
                    }
                }
                ImGui::EndTabItem();
            }

            // 2. Secoes + Mapa de Entropia 128 bins
            if (ImGui::BeginTabItem(tSec)) {
                ImGui::Dummy(ImVec2(0, 4.0f * dpi));
                if (r.hasEntropyProfile) {
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::TextSecondary, "Mapa de entropia ao longo do arquivo (passe o mouse para ver cada faixa):");
                    ImGui::PopFont();
                    drawEntropySpectrum(r.entropyProfile.data(), r.entropyProfile.size(),
                                        ImGui::GetContentRegionAvail().x, 56.0f * dpi, dpi, app.fonts);
                    ImGui::Dummy(ImVec2(0, 6.0f * dpi));
                }
                if (!r.pe.isPe || r.pe.sections.empty()) {
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::TextMuted, "Este arquivo não tem tabela de seções PE.");
                    ImGui::PopFont();
                } else {
                    constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                                   ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                    if (ImGui::BeginTable("##SecTbl", 7, kF, ImGui::GetContentRegionAvail())) {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("Seção",      ImGuiTableColumnFlags_WidthFixed, 92.0f * dpi);
                        ImGui::TableSetupColumn("Virt. Addr", ImGuiTableColumnFlags_WidthFixed, 90.0f * dpi);
                        ImGui::TableSetupColumn("Virt. Size", ImGuiTableColumnFlags_WidthFixed, 90.0f * dpi);
                        ImGui::TableSetupColumn("Raw Size",   ImGuiTableColumnFlags_WidthFixed, 90.0f * dpi);
                        ImGui::TableSetupColumn("Perm.",      ImGuiTableColumnFlags_WidthFixed, 58.0f * dpi);
                        ImGui::TableSetupColumn("Entropia",   ImGuiTableColumnFlags_WidthFixed, 196.0f * dpi);
                        ImGui::TableSetupColumn("Notas",      ImGuiTableColumnFlags_WidthStretch, 1.0f);
                        ImGui::TableHeadersRow();
                        for (const auto& s : r.pe.sections) {
                            ImGui::TableNextRow();
                            ImGui::PushFont(app.fonts.monoSmall);
                            ImGui::TableSetColumnIndex(0);
                            ImGui::TextColored(s.isPackerSection ? palette::Amber : palette::TextPrimary, "%s", s.name.c_str());
                            ImGui::TableSetColumnIndex(1);
                            ImGui::TextColored(palette::TextSecondary, "0x%08X", s.virtualAddress);
                            ImGui::TableSetColumnIndex(2);
                            ImGui::TextColored(palette::TextSecondary, "0x%08X", s.virtualSize);
                            ImGui::TableSetColumnIndex(3);
                            ImGui::TextColored(palette::TextSecondary, "0x%08X", s.rawSize);
                            ImGui::TableSetColumnIndex(4);
                            char perm[4] = { s.isReadable ? 'R' : '-', s.isWritable ? 'W' : '-', s.isExecutable ? 'X' : '-', '\0' };
                            const bool rwx = s.isWritable && s.isExecutable;
                            ImGui::TextColored(rwx ? palette::Amber : palette::TextSecondary, "%s", perm);
                            ImGui::TableSetColumnIndex(5);
                            ImGui::TextColored(entropyColor(s.entropy), "%.2f", s.entropy);
                            ImGui::SameLine(0, 8.0f * dpi);
                            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 3.0f * dpi);
                            drawEntropyBar(s.entropy, 126.0f * dpi, 8.0f * dpi);
                            ImGui::PopFont();
                            ImGui::TableSetColumnIndex(6);
                            std::string obs = s.note;
                            if (s.containsEntryPoint) obs = obs.empty() ? "Entry Point" : ("Entry Point | " + obs);
                            ImGui::PushFont(app.fonts.smallText);
                            ImGui::TextColored((s.isPackerSection || rwx) ? palette::Amber : palette::TextMuted,
                                               "%s", obs.empty() ? "-" : obs.c_str());
                            ImGui::PopFont();
                        }
                        ImGui::EndTable();
                    }
                }
                ImGui::EndTabItem();
            }

            // 3. Imports / IAT
            if (ImGui::BeginTabItem(tIat)) {
                ImGui::Dummy(ImVec2(0, 4.0f * dpi));
                ImGui::Checkbox("Só APIs sensíveis", &app.xrayOnlySensitiveImports);
                ImGui::SameLine(0, 14.0f * dpi);
                ImGui::SetNextItemWidth(240.0f * dpi);
                ImGui::InputTextWithHint("##IatQ", "Filtrar DLL ou função...", app.xrayImportSearch, sizeof(app.xrayImportSearch));
                const std::string q = text::toLowerAscii(text::trim(app.xrayImportSearch));
                if (!r.pe.isPe || r.pe.imports.empty()) {
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::TextMuted, "Sem tabela de imports nativa.");
                    ImGui::PopFont();
                } else {
                    constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                                   ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                    if (ImGui::BeginTable("##IatTbl", 3, kF, ImGui::GetContentRegionAvail())) {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("DLL",       ImGuiTableColumnFlags_WidthStretch, 0.28f);
                        ImGui::TableSetupColumn("Função",    ImGuiTableColumnFlags_WidthStretch, 0.42f);
                        ImGui::TableSetupColumn("Categoria", ImGuiTableColumnFlags_WidthStretch, 0.30f);
                        ImGui::TableHeadersRow();
                        for (const auto& imp : r.pe.imports) {
                            if (app.xrayOnlySensitiveImports && imp.category == ApiCategory::Normal) continue;
                            if (!q.empty() &&
                                text::toLowerAscii(imp.dllName).find(q) == std::string::npos &&
                                text::toLowerAscii(imp.functionName).find(q) == std::string::npos) continue;
                            ImGui::TableNextRow();
                            ImGui::PushFont(app.fonts.monoSmall);
                            ImGui::TableSetColumnIndex(0);
                            ImGui::TextColored(palette::TextSecondary, "%s", imp.dllName.c_str());
                            ImGui::TableSetColumnIndex(1);
                            const bool sens = imp.category != ApiCategory::Normal;
                            ImGui::TextColored(sens ? palette::TextPrimary : palette::TextSecondary, "%s", imp.functionName.c_str());
                            ImGui::PopFont();
                            ImGui::TableSetColumnIndex(2);
                            if (sens) {
                                drawBadge(apiCategoryLabel(imp.category),
                                          imp.category == ApiCategory::CredentialAccess ? palette::Amber : palette::AmberSoft, dpi, 0.12f);
                            } else {
                                ImGui::PushFont(app.fonts.smallText);
                                ImGui::TextColored(palette::TextMuted, "Comum");
                                ImGui::PopFont();
                            }
                        }
                        ImGui::EndTable();
                    }
                }
                ImGui::EndTabItem();
            }

            // 4. Strings & IOCs
            if (ImGui::BeginTabItem(tIoc)) {
                ImGui::Dummy(ImVec2(0, 4.0f * dpi));
                ImGui::PushFont(app.fonts.smallText);
                ImGui::TextColored(palette::TextMuted, "%u ASCII  |  %u UTF-16LE  |  %s varridos%s",
                                   r.strings.totalAsciiStrings, r.strings.totalUtf16Strings,
                                   text::formatBytes(r.strings.bytesScanned).c_str(),
                                   r.strings.truncated ? " (truncado pelo limite)" : "");
                ImGui::PopFont();
                if (r.strings.iocs.empty()) {
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::Green, "Nenhum IOC encontrado.");
                    ImGui::PopFont();
                } else {
                    constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                                   ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                    if (ImGui::BeginTable("##IocTbl", 4, kF, ImGui::GetContentRegionAvail())) {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("Categoria", ImGuiTableColumnFlags_WidthFixed, 160.0f * dpi);
                        ImGui::TableSetupColumn("Padrão",    ImGuiTableColumnFlags_WidthFixed, 185.0f * dpi);
                        ImGui::TableSetupColumn("Enc.",      ImGuiTableColumnFlags_WidthFixed, 62.0f * dpi);
                        ImGui::TableSetupColumn("Trecho",    ImGuiTableColumnFlags_WidthStretch, 1.0f);
                        ImGui::TableHeadersRow();
                        for (const auto& ioc : r.strings.iocs) {
                            ImGui::TableNextRow();
                            const bool crit = ioc.category == IocCategory::ExfilWebhook || ioc.category == IocCategory::DefenseEvasion;
                            ImGui::TableSetColumnIndex(0);
                            drawBadge(iocCategoryLabel(ioc.category), crit ? palette::Red : palette::Amber, dpi, 0.13f);
                            ImGui::TableSetColumnIndex(1);
                            ImGui::PushFont(app.fonts.smallText);
                            ImGui::TextUnformatted(ioc.ruleName.c_str());
                            ImGui::PopFont();
                            ImGui::TableSetColumnIndex(2);
                            ImGui::PushFont(app.fonts.monoSmall);
                            ImGui::TextColored(palette::TextMuted, "%s", ioc.isUtf16 ? "UTF-16" : "ASCII");
                            ImGui::TableSetColumnIndex(3);
                            ImGui::PushStyleColor(ImGuiCol_Text, palette::TextSecondary);
                            ImGui::TextWrapped("%s", ioc.value.c_str());
                            ImGui::PopStyleColor();
                            ImGui::PopFont();
                        }
                        ImGui::EndTable();
                    }
                }
                ImGui::EndTabItem();
            }

            // 5. .NET Metadata or ZIP/MSI Archive contents
            if (r.dotNet.parsed) {
                std::snprintf(tExtra, sizeof(tExtra), ".NET CLR (%u #US)###Extra", r.dotNet.userStringCount);
                if (ImGui::BeginTabItem(tExtra)) {
                    ImGui::Dummy(ImVec2(0, 4.0f * dpi));
                    kvLine("Runtime", r.dotNet.runtimeVersion, true, palette::TextPrimary, app.fonts, 150.0f * dpi);
                    kvLine("Streams", text::joinPreview(r.dotNet.streamNames, 10), true, palette::TextSecondary, app.fonts, 150.0f * dpi);
                    kvLine("Strings #US", std::to_string(r.dotNet.userStringCount), true, palette::TextSecondary, app.fonts, 150.0f * dpi);
                    if (r.dotNet.hasObfuscatorHint) {
                        kvLine("Ofuscador", r.dotNet.obfuscatorName, false, palette::Amber, app.fonts, 150.0f * dpi);
                    }
                    if (!r.dotNet.suspiciousTypes.empty()) {
                        kvLine("Tipos sensíveis", text::joinPreview(r.dotNet.suspiciousTypes, 16), true, palette::AmberSoft, app.fonts, 150.0f * dpi);
                    }
                    hairlineRule(5.0f * dpi);
                    ImGui::PushFont(app.fonts.smallText);
                    ImGui::TextColored(palette::TextMuted, "Amostra de strings do stream #US:");
                    ImGui::PopFont();
                    if (ImGui::BeginChild("##UsList", ImGui::GetContentRegionAvail(), ImGuiChildFlags_None)) {
                        ImGui::PushFont(app.fonts.monoSmall);
                        for (const auto& s : r.dotNet.userStringSamples) {
                            ImGui::TextColored(palette::TextSecondary, "%s", s.c_str());
                        }
                        ImGui::PopFont();
                    }
                    ImGui::EndChild();
                    ImGui::EndTabItem();
                }
            } else if (r.archive.isArchive) {
                std::snprintf(tExtra, sizeof(tExtra), "Pacote %s (%u)###Extra", r.archive.format.c_str(), r.archive.totalEntries);
                if (ImGui::BeginTabItem(tExtra)) {
                    ImGui::Dummy(ImVec2(0, 4.0f * dpi));
                    constexpr ImGuiTableFlags kF = ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg |
                                                   ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp;
                    if (ImGui::BeginTable("##ZipTbl", 5, kF, ImGui::GetContentRegionAvail())) {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("Score",   ImGuiTableColumnFlags_WidthFixed, 54.0f * dpi);
                        ImGui::TableSetupColumn("Entrada", ImGuiTableColumnFlags_WidthStretch, 0.45f);
                        ImGui::TableSetupColumn("Tamanho", ImGuiTableColumnFlags_WidthFixed, 86.0f * dpi);
                        ImGui::TableSetupColumn("Senha",   ImGuiTableColumnFlags_WidthFixed, 64.0f * dpi);
                        ImGui::TableSetupColumn("Nota",    ImGuiTableColumnFlags_WidthStretch, 0.40f);
                        ImGui::TableHeadersRow();
                        for (const auto& e : r.archive.entries) {
                            ImGui::TableNextRow();
                            ImGui::TableSetColumnIndex(0);
                            ImGui::PushFont(app.fonts.monoSmall);
                            ImGui::TextColored(scoreColor(e.riskScore), "%3d", e.riskScore);
                            ImGui::TableSetColumnIndex(1);
                            ImGui::TextColored(e.executableLike ? palette::TextPrimary : palette::TextSecondary, "%s", e.name.c_str());
                            ImGui::TableSetColumnIndex(2);
                            ImGui::TextColored(palette::TextSecondary, "%s", text::formatBytes(e.uncompressedSize).c_str());
                            ImGui::PopFont();
                            ImGui::TableSetColumnIndex(3);
                            ImGui::TextColored(e.encrypted ? palette::Amber : palette::TextMuted, "%s", e.encrypted ? "Sim" : "Não");
                            ImGui::TableSetColumnIndex(4);
                            ImGui::PushFont(app.fonts.smallText);
                            ImGui::TextColored(e.riskScore >= 20 ? palette::Amber : palette::TextMuted,
                                               "%s", e.note.empty() ? (e.inspected ? "Analisado em memória" : "-") : e.note.c_str());
                            ImGui::PopFont();
                        }
                        ImGui::EndTable();
                    }
                    ImGui::EndTabItem();
                }
            }

            ImGui::EndTabBar();
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

} // namespace

void renderXRay(AppController& app) {
    const float dpi = app.dpi;
    const float availW = ImGui::GetContentRegionAvail().x;

    ImGui::PushFont(app.fonts.title);
    ImGui::TextColored(palette::TextPrimary, "Raio-X");
    ImGui::PopFont();

    const float pickW = 160.0f * dpi;
    ImGui::SameLine(std::max(ImGui::GetCursorPosX() + 16.0f * dpi, ImGui::GetCursorStartPos().x + availW - pickW));
    if (secondaryButton("Escolher arquivo...", ImVec2(pickW, 30.0f * dpi))) {
        const std::string picked = app.pickFile("Escolha um arquivo para inspecionar");
        if (!picked.empty()) app.inspectInXRay(picked, false);
    }

    ImGui::PushFont(app.fonts.smallText);
    ImGui::TextColored(palette::TextSecondary, "Inspeção profunda sob demanda: PE, entropia, .NET, ZIP, Zone.Identifier e regras JSON.");
    ImGui::PopFont();

    if (app.isXRayBusy()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
        if (ImGui::BeginChild("##XRayLoad", ImVec2(availW, 170.0f * dpi), ImGuiChildFlags_Borders)) {
            decorateCard(6.0f * dpi);
            ImGui::SetCursorPos(ImVec2(24.0f * dpi, 50.0f * dpi));
            ImGui::PushFont(app.fonts.semibold);
            ImGui::TextColored(palette::BlueHover, "Lendo arquivo...");
            ImGui::PopFont();
            ImGui::SetCursorPosX(24.0f * dpi);
            ImGui::PushFont(app.fonts.monoSmall);
            ImGui::TextColored(palette::TextSecondary, "%s", app.xrayTarget().c_str());
            ImGui::PopFont();
            ImGui::SetCursorPosX(24.0f * dpi);
            ImGui::PushFont(app.fonts.smallText);
            ImGui::TextColored(palette::TextMuted, "Calculando SHA-256, assinatura digital, Zone.Identifier, PE/.NET, entropia e IOCs.");
            ImGui::PopFont();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
        return;
    }

    if (!app.hasXRay()) {
        renderEmptyDropZone(app, availW, dpi);
        return;
    }

    const AnalysisResult& r = app.xray();
    const ImVec4 vCol = verdictColor(r.verdict);

    // Header Card with 240-deg Radial Gauge
    const float headH = 148.0f * dpi;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(20.0f * dpi, 15.0f * dpi));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8.0f * dpi, 6.0f * dpi));
    if (ImGui::BeginChild("##XRayHead", ImVec2(availW, headH), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
        decorateCard(6.0f * dpi, &vCol, 3.5f * dpi);

        // Left Radial Risk Gauge
        const float gaugeD = 112.0f * dpi;
        ImGui::BeginGroup();
        drawRiskGauge(r.riskScore, gaugeD, dpi, app.fonts);
        ImGui::EndGroup();

        ImGui::SameLine(0, 18.0f * dpi);

        // Right details & action buttons
        ImGui::BeginGroup();
        ImGui::PushFont(app.fonts.title);
        ImGui::TextColored(palette::TextPrimary, "%s", r.fileName.c_str());
        ImGui::PopFont();

        ImGui::SameLine(0, 10.0f * dpi);
        ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 3.0f * dpi);
        drawVerdictBadge(r.verdict, dpi);

        if (r.antiFpCapped) {
            ImGui::SameLine(0, 6.0f * dpi);
            drawBadge("Teto Anti-FP", palette::BlueHover, dpi, 0.14f);
        }
        if (r.zone.present && r.zone.fromInternet) {
            ImGui::SameLine(0, 6.0f * dpi);
            const std::string zTag = r.zone.sourceTag.empty() ? "Internet (MOTW)" : ("Web: " + r.zone.sourceTag);
            drawBadge(zTag.c_str(), r.zone.fromUntrustedHost ? palette::Amber : palette::Blue, dpi, 0.13f);
            if (ImGui::IsItemHovered() && (!r.zone.hostUrl.empty() || !r.zone.referrerUrl.empty())) {
                ImGui::SetTooltip("HostUrl: %s\nReferrer: %s",
                                  r.zone.hostUrl.empty() ? "-" : r.zone.hostUrl.c_str(),
                                  r.zone.referrerUrl.empty() ? "-" : r.zone.referrerUrl.c_str());
            }
        }

        ImGui::PushFont(app.fonts.smallText);
        ImGui::TextColored(palette::TextSecondary, "%s  |  %s", r.classification.c_str(), r.summary.c_str());
        ImGui::PopFont();

        ImGui::PushFont(app.fonts.monoSmall);
        ImGui::TextColored(palette::TextMuted, "%s", text::clipMiddle(r.filePath, 96).c_str());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", r.filePath.c_str());
        ImGui::PopFont();

        ImGui::Dummy(ImVec2(0, 3.0f * dpi));
        const float ah = 27.0f * dpi;
        ImGui::BeginDisabled(r.verdict == Verdict::Error);
        if (dangerButton("Isolar na quarentena", ImVec2(0, ah))) {
            if (app.quarantineAnalysis(r)) app.activeTab = NavTab::Quarantine;
        }
        ImGui::SameLine(0, 6.0f * dpi);
        ImGui::BeginDisabled(!text::isValidSha256Hex(r.sha256) || r.verdict == Verdict::Whitelisted);
        if (secondaryButton("Confiar (SHA-256)", ImVec2(0, ah))) {
            if (app.whitelistHash(r.sha256, r.fileName, r.filePath)) app.inspectInXRay(r.filePath, false);
        }
        ImGui::EndDisabled();
        ImGui::SameLine(0, 6.0f * dpi);
        if (secondaryButton("Copiar SHA-256", ImVec2(0, ah))) app.copyToClipboard(r.sha256);
        ImGui::SameLine(0, 6.0f * dpi);
        if (secondaryButton("Exportar .md", ImVec2(0, ah))) app.exportCurrentXRay(false);
        ImGui::SameLine(0, 6.0f * dpi);
        if (secondaryButton("Exportar .json", ImVec2(0, ah))) app.exportCurrentXRay(true);
        ImGui::SameLine(0, 6.0f * dpi);
        if (secondaryButton("Reanalisar", ImVec2(0, ah))) app.inspectInXRay(r.filePath, false);
        ImGui::EndDisabled();
        ImGui::EndGroup();
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();

    if (r.verdict == Verdict::Error) {
        ImGui::TextColored(palette::Red, "Erro de leitura: %s", r.errorMessage.c_str());
        return;
    }

    // Online SHA-256 second-opinion bar (never uploads files)
    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14.0f * dpi, 9.0f * dpi));
    if (ImGui::BeginChild("##LookupStrip", ImVec2(availW, 44.0f * dpi), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar)) {
        ImGui::PushFont(app.fonts.smallText);
        ImGui::AlignTextToFramePadding();
        ImGui::TextColored(palette::TextSecondary, "Segunda opinião online (envia só o SHA-256):");
        ImGui::PopFont();
        ImGui::SameLine(0, 10.0f * dpi);

        ImGui::BeginDisabled(app.isLookupBusy() || !text::isValidSha256Hex(r.sha256));
        if (secondaryButton(app.isLookupBusy() ? "Consultando..." : "MalwareBazaar", ImVec2(0, 24.0f * dpi))) {
            app.runOnlineLookup(false);
        }
        ImGui::SameLine(0, 6.0f * dpi);
        if (secondaryButton("VirusTotal", ImVec2(0, 24.0f * dpi))) {
            app.runOnlineLookup(true);
        }
        ImGui::EndDisabled();

        renderLookupBadge(app.lookupMalwareBazaar(), dpi, app.fonts);
        renderLookupBadge(app.lookupVirusTotal(), dpi, app.fonts);
    }
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();

    // Two metadata cards
    const float gap = 12.0f * dpi;
    const float halfW = (availW - gap) * 0.5f;
    const float infoH = 166.0f * dpi;
    const float lw = 122.0f * dpi;

    ImGui::PushStyleColor(ImGuiCol_ChildBg, palette::BgSurface);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(15.0f * dpi, 12.0f * dpi));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(6.0f * dpi, 4.0f * dpi));
    if (ImGui::BeginChild("##XMetaL", ImVec2(halfW, infoH), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading("Integridade e origem", app.fonts);
        hairlineRule(3.0f * dpi);

        char ent[32]{};
        std::snprintf(ent, sizeof(ent), "%.3f / 8.000", r.fileEntropy);
        kvLine("SHA-256", r.sha256, true, palette::TextPrimary, app.fonts, lw);
        kvLine("Tamanho", text::formatBytes(r.fileSize) + " (" + std::to_string(r.fileSize) + " B)", true, palette::TextSecondary, app.fonts, lw);
        kvLine("Entropia", ent, true, entropyColor(r.fileEntropy), app.fonts, lw);
        kvLine("Assinatura", signatureLabel(r.signature.status), false, signatureColor(r.signature.status), app.fonts, lw);
        if (!r.signature.signerName.empty()) {
            kvLine("Editor", r.signature.signerName + (r.signature.isCatalogSigned ? " (catálogo)" : " (embutida)"),
                   false, palette::TextPrimary, app.fonts, lw);
        } else if (r.zone.present) {
            kvLine("Zone.Identifier", "Zona " + std::to_string(r.zone.zoneId) + " (" + r.zone.zoneLabel + ")",
                   false, r.zone.fromInternet ? palette::AmberSoft : palette::TextSecondary, app.fonts, lw);
        }
    }
    ImGui::EndChild();

    ImGui::SameLine(0, gap);

    if (ImGui::BeginChild("##XMetaR", ImVec2(halfW, infoH), ImGuiChildFlags_Borders)) {
        decorateCard(6.0f * dpi);
        sectionHeading(r.pe.isPe ? "Estrutura PE" : (r.archive.isArchive ? "Pacote compactado" : "Formato"), app.fonts);
        hairlineRule(3.0f * dpi);

        if (r.pe.isPe && r.pe.isValid) {
            std::string kind = r.pe.isDriver ? "Driver" : (r.pe.isDll ? "DLL" : "EXE");
            if (r.pe.isDotNet) kind += " (.NET)";
            char ep[48]{};
            std::snprintf(ep, sizeof(ep), "0x%08X (%zu seções)", r.pe.entryPointRva, r.pe.sections.size());
            std::string mit;
            if (r.pe.hasAslr) mit += "ASLR ";
            if (r.pe.hasDep)  mit += "DEP ";
            if (r.pe.hasCfg)  mit += "CFG ";
            kvLine("Arquitetura", r.pe.architectureLabel + "  |  " + kind, false, palette::TextPrimary, app.fonts, lw);
            kvLine("Subsistema", r.pe.subsystemLabel, false, palette::TextSecondary, app.fonts, lw);
            kvLine("Compilado", text::formatPeTime(r.pe.timeDateStamp), true, palette::TextSecondary, app.fonts, lw);
            kvLine("Entry Point", ep, true, r.pe.entryPointOutsideCode ? palette::Amber : palette::TextSecondary, app.fonts, lw);
            kvLine("Mitigações", mit.empty() ? "Nenhuma" : mit, true, palette::TextSecondary, app.fonts, lw);
        } else if (r.archive.isArchive) {
            kvLine("Tipo", r.archive.format, false, palette::TextPrimary, app.fonts, lw);
            kvLine("Entradas", std::to_string(r.archive.totalEntries) + " (" + std::to_string(r.archive.inspectedEntries) + " inspecionadas)", true, palette::TextSecondary, app.fonts, lw);
            kvLine("Com senha", std::to_string(r.archive.encryptedExecutables) + " executável(is)", true,
                   r.archive.encryptedExecutables ? palette::Amber : palette::TextSecondary, app.fonts, lw);
            kvLine("Extensão dupla", std::to_string(r.archive.doubleExtensionCount), true,
                   r.archive.doubleExtensionCount ? palette::Red : palette::TextSecondary, app.fonts, lw);
        } else {
            char ms[32]{};
            std::snprintf(ms, sizeof(ms), "%.1f ms", r.durationMs);
            kvLine("Tipo", r.isScript ? ("Script (" + r.extension + ")") : "Binário / dados", false, palette::TextPrimary, app.fonts, lw);
            kvLine("Strings", std::to_string(r.strings.totalAsciiStrings) + " ASCII / " + std::to_string(r.strings.totalUtf16Strings) + " UTF-16", true, palette::TextSecondary, app.fonts, lw);
            kvLine("Regras JSON", std::to_string(r.ruleHits.size()) + " acerto(s)", true, r.ruleHits.empty() ? palette::Green : palette::Red, app.fonts, lw);
            kvLine("Tempo", ms, true, palette::TextMuted, app.fonts, lw);
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();

    renderForensicTabs(app, r, availW, dpi);
}

} // namespace crivo::ui
