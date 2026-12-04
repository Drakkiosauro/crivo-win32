// Loads user-editable JSON detection rules from %LOCALAPPDATA%\Crivo\rules at runtime.
#include "engine/RuleSet.hpp"
#include "core/Text.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace crivo::engine {

using nlohmann::json;

namespace {

bool parseHexPattern(const std::string& raw, std::vector<int16_t>& out) {
    out.clear();
    std::istringstream iss(raw);
    std::string tok;
    while (iss >> tok) {
        if (tok == "??" || tok == "?") {
            out.push_back(-1);
        } else if (tok.size() == 2 &&
                   std::isxdigit(static_cast<unsigned char>(tok[0])) &&
                   std::isxdigit(static_cast<unsigned char>(tok[1]))) {
            out.push_back(static_cast<int16_t>(std::stoi(tok, nullptr, 16)));
        } else {
            out.clear();
            return false;
        }
    }
    return !out.empty();
}

bool containsAsciiCaseInsensitive(const uint8_t* data, size_t size, const std::string& needleLower) noexcept {
    const size_t n = needleLower.size();
    if (n == 0 || size < n) return false;
    const unsigned char first = static_cast<unsigned char>(needleLower[0]);
    const unsigned char firstUpper = (first >= 'a' && first <= 'z') ? static_cast<unsigned char>(first - ('a' - 'A')) : first;

    const size_t limit = size - n;
    for (size_t i = 0; i <= limit; ++i) {
        const uint8_t b = data[i];
        if (b != first && b != firstUpper) continue;
        size_t j = 1;
        while (j < n) {
            unsigned char c = data[i + j];
            if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
            if (c != static_cast<unsigned char>(needleLower[j])) break;
            ++j;
        }
        if (j == n) return true;
    }
    return false;
}

bool containsUtf16LeCaseInsensitive(const uint8_t* data, size_t size, const std::string& needleLower) noexcept {
    const size_t n = needleLower.size();
    if (n == 0 || size < n * 2) return false;
    const unsigned char first = static_cast<unsigned char>(needleLower[0]);
    const unsigned char firstUpper = (first >= 'a' && first <= 'z') ? static_cast<unsigned char>(first - ('a' - 'A')) : first;

    const size_t limit = size - n * 2;
    for (size_t i = 0; i <= limit; ++i) {
        if (data[i + 1] != 0x00) continue;
        const uint8_t b = data[i];
        if (b != first && b != firstUpper) continue;
        size_t j = 1;
        while (j < n) {
            if (data[i + j * 2 + 1] != 0x00) break;
            unsigned char c = data[i + j * 2];
            if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
            if (c != static_cast<unsigned char>(needleLower[j])) break;
            ++j;
        }
        if (j == n) return true;
    }
    return false;
}

bool containsHex(const uint8_t* data, size_t size, const std::vector<int16_t>& pat) noexcept {
    const size_t n = pat.size();
    if (n == 0 || size < n) return false;
    const size_t limit = size - n;
    for (size_t i = 0; i <= limit; ++i) {
        size_t j = 0;
        while (j < n && (pat[j] < 0 || data[i + j] == static_cast<uint8_t>(pat[j]))) {
            ++j;
        }
        if (j == n) return true;
    }
    return false;
}

SignalClass parseSignalClass(const std::string& s) {
    const std::string lo = text::toLowerAscii(s);
    if (lo == "dual_use") return SignalClass::DualUseCapability;
    if (lo == "persistence" || lo == "dropper") return SignalClass::PersistenceOrDropper;
    return SignalClass::MaliciousIntent;
}

} // namespace

RuleSet::RuleSet(std::string rulesDirUtf8)
    : rulesDir_(std::move(rulesDirUtf8)) {}

void RuleSet::ensureDefaultPack() const {
    const std::filesystem::path dir(text::toWide(rulesDir_));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    for (const auto& it : std::filesystem::directory_iterator(dir, ec)) {
        if (it.is_regular_file(ec) && text::toLowerAscii(text::toUtf8(it.path().extension().wstring())) == ".json") {
            return;
        }
    }

    using text::joinParts;
    json pack = {
        {"schema", 1},
        {"pack", "Crivo Regras Base"},
        {"notes", "Adicione novos arquivos .json nesta pasta e clique em Recarregar nas configuracoes."},
        {"rules", json::array({
            {
                {"id", "RULE-CLIPPER-01"},
                {"name", "Troca de endereço cripto na área de transferência"},
                {"family", "CryptoClipper"},
                {"description", "Combina regex de carteiras BTC/ETH/XMR para substituir endereços copiados."},
                {"weight", 28},
                {"signal_class", "malicious"},
                {"min_matches", 2},
                {"strings", json::array({
                    joinParts({"^(bc1|", "[13])[a-zA-HJ-NP-Z0-9]"}),
                    joinParts({"^0x[a-fA-F0-9]", "{40}$"}),
                    joinParts({"^4[0-9AB][1-9A-HJ-NP-Za-km-z]", "{93}$"}),
                    joinParts({"^T[A-Za-z1-9]", "{33}$"})
                })}
            },
            {
                {"id", "RULE-RAT-ASYNC"},
                {"name", "Marcadores comuns de família AsyncRAT / DCRat"},
                {"family", "AsyncRAT"},
                {"description", "Combinação de strings internas vistas em builds padrão de RAT .NET."},
                {"weight", 36},
                {"signal_class", "malicious"},
                {"min_matches", 3},
                {"strings", json::array({
                    joinParts({"Pastebin", "BDOS"}),
                    joinParts({"Async", "Client"}),
                    joinParts({"Anti_", "Analysis"}),
                    joinParts({"Client", "Socket"}),
                    joinParts({"HWID", "Install"})
                })}
            },
            {
                {"id", "RULE-STEALER-ARCHIVE"},
                {"name", "Estrutura de log de InfoStealer"},
                {"family", "GenericStealer"},
                {"description", "Nomes típicos de relatórios montados por stealers antes de compactar e enviar."},
                {"weight", 32},
                {"signal_class", "malicious"},
                {"min_matches", 3},
                {"strings", json::array({
                    joinParts({"All Pass", "words.txt"}),
                    joinParts({"Auto", "Fills.txt"}),
                    joinParts({"UserInfo", "rmation.txt"}),
                    joinParts({"Credit", "Cards.txt"}),
                    joinParts({"System", "Info.txt"}),
                    joinParts({"Installed", "Browsers.txt"})
                })}
            },
            {
                {"id", "RULE-UAC-FODHELPER"},
                {"name", "Tentativa de bypass de UAC (fodhelper / ms-settings)"},
                {"family", "UACBypass"},
                {"description", "Sequestro de protocolo ms-settings no registro combinado com DelegateExecute."},
                {"weight", 30},
                {"signal_class", "malicious"},
                {"min_matches", 2},
                {"strings", json::array({
                    joinParts({"ms-settings\\shell\\", "open\\command"}),
                    joinParts({"Delegate", "Execute"}),
                    joinParts({"fod", "helper.exe"})
                })}
            },
            {
                {"id", "RULE-SCRIPT-STAGER"},
                {"name", "Dropper de script com desativação de alertas"},
                {"family", "ScriptDropper"},
                {"description", "Script combinando execução em segundo plano com comandos de ocultação e persistência."},
                {"weight", 26},
                {"signal_class", "dropper"},
                {"extensions", json::array({".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta"})},
                {"min_matches", 2},
                {"strings", json::array({
                    joinParts({"wscript", ".shell"}),
                    joinParts({"adodb", ".stream"}),
                    joinParts({"saveto", "file"}),
                    joinParts({"xmlhttp", "open"})
                })}
            }
        })}
    };

    const std::filesystem::path outPath = dir / L"default_rules.json";
    std::ofstream ofs(outPath, std::ios::binary | std::ios::trunc);
    if (ofs.is_open()) {
        ofs << pack.dump(2);
    }
}

RuleLoadStats RuleSet::reload() {
    ensureDefaultPack();

    std::vector<CompiledRule> loaded;
    RuleLoadStats st;
    const std::filesystem::path dir(text::toWide(rulesDir_));
    std::error_code ec;

    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const std::string ext = text::toLowerAscii(text::toUtf8(entry.path().extension().wstring()));
        if (ext != ".json") continue;

        const std::string fileName = text::toUtf8(entry.path().filename().wstring());
        std::ifstream ifs(entry.path(), std::ios::binary);
        if (!ifs.is_open()) {
            st.errors.push_back(fileName + ": falha ao abrir");
            continue;
        }

        try {
            json doc;
            ifs >> doc;
            if (!doc.contains("rules") || !doc["rules"].is_array()) {
                st.errors.push_back(fileName + ": campo 'rules' ausente ou inválido");
                continue;
            }
            ++st.filesLoaded;

            for (const auto& r : doc["rules"]) {
                CompiledRule cr;
                cr.id = text::trim(r.value("id", ""));
                cr.name = text::trim(r.value("name", cr.id));
                cr.family = text::trim(r.value("family", "Custom"));
                cr.description = text::trim(r.value("description", ""));
                cr.sourceFile = fileName;
                cr.weight = std::clamp(r.value("weight", 25), 1, 80);
                cr.signalClass = parseSignalClass(r.value("signal_class", "malicious"));
                cr.matchAll = r.value("match_all", false);
                cr.minMatches = std::max<uint32_t>(1u, r.value("min_matches", 1u));
                cr.enabled = r.value("enabled", true);

                if (r.contains("extensions") && r["extensions"].is_array()) {
                    for (const auto& ex : r["extensions"]) {
                        if (ex.is_string()) {
                            std::string e = text::toLowerAscii(text::trim(ex.get<std::string>()));
                            if (!e.empty() && e[0] != '.') e.insert(e.begin(), '.');
                            if (!e.empty()) cr.extensions.push_back(std::move(e));
                        }
                    }
                }
                if (r.contains("strings") && r["strings"].is_array()) {
                    for (const auto& s : r["strings"]) {
                        if (s.is_string()) {
                            const std::string lo = text::toLowerAscii(s.get<std::string>());
                            if (lo.size() >= 3) cr.textTermsLower.push_back(lo);
                        }
                    }
                }
                if (r.contains("hex") && r["hex"].is_array()) {
                    for (const auto& hx : r["hex"]) {
                        if (hx.is_string()) {
                            std::vector<int16_t> bytes;
                            if (parseHexPattern(hx.get<std::string>(), bytes)) {
                                cr.hexTerms.push_back({hx.get<std::string>(), std::move(bytes)});
                            }
                        }
                    }
                }

                const size_t totalTerms = cr.textTermsLower.size() + cr.hexTerms.size();
                if (cr.id.empty() || totalTerms == 0) continue;
                if (cr.matchAll) cr.minMatches = static_cast<uint32_t>(totalTerms);
                if (cr.minMatches > totalTerms) cr.minMatches = static_cast<uint32_t>(totalTerms);
                if (cr.enabled) ++st.rulesActive;
                loaded.push_back(std::move(cr));
            }
        } catch (const json::exception& ex) {
            st.errors.push_back(fileName + ": JSON inválido (" + ex.what() + ")");
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    rules_ = std::move(loaded);
    lastStats_ = st;
    return st;
}

std::vector<RuleHit> RuleSet::match(const uint8_t* data, size_t size, const std::string& extensionLower) const {
    std::vector<RuleHit> hits;
    if (!data || size < 4) return hits;

    std::vector<CompiledRule> copy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        copy = rules_;
    }

    for (const auto& r : copy) {
        if (!r.enabled) continue;
        if (!r.extensions.empty() &&
            std::find(r.extensions.begin(), r.extensions.end(), extensionLower) == r.extensions.end()) {
            continue;
        }

        std::vector<std::string> matched;
        for (const auto& term : r.textTermsLower) {
            if (containsAsciiCaseInsensitive(data, size, term) ||
                containsUtf16LeCaseInsensitive(data, size, term)) {
                matched.push_back(term);
            }
        }
        for (const auto& hx : r.hexTerms) {
            if (containsHex(data, size, hx.bytes)) {
                matched.push_back("hex:" + text::clipEnd(hx.label, 24));
            }
        }

        if (matched.size() >= r.minMatches) {
            hits.push_back({
                r.id, r.name, r.family, r.description, r.sourceFile,
                r.weight, r.signalClass, std::move(matched)
            });
        }
    }
    return hits;
}

std::vector<RuleSummary> RuleSet::listRules() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RuleSummary> out;
    out.reserve(rules_.size());
    for (const auto& r : rules_) {
        out.push_back({
            r.id, r.name, r.family, r.description, r.sourceFile,
            r.weight, r.textTermsLower.size() + r.hexTerms.size(), r.minMatches, r.enabled
        });
    }
    return out;
}

RuleLoadStats RuleSet::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lastStats_;
}

} // namespace crivo::engine
