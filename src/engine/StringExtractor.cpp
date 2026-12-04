// Pattern-based IOC scanner. Needles are joined at runtime so Crivo avoids flagging its own binary.
#include "engine/StringExtractor.hpp"
#include "core/Text.hpp"

#include <array>
#include <cctype>
#include <string_view>
#include <unordered_set>

namespace crivo::engine {

namespace {

constexpr size_t kMinRun = 5;
constexpr size_t kMaxRun = 512;
constexpr size_t kMaxIocs = 256;
constexpr size_t kMaxPerCategory = 48;

struct Pattern {
    IocCategory category;
    std::string label;
    std::string needleLower;
    bool wordBoundary = false;
};

// Labels deliberately avoid containing the literal English needles scanned inside .rdata.
const std::vector<Pattern>& builtinPatterns() {
    static const std::vector<Pattern> patterns = [] {
        using text::joinParts;
        std::vector<Pattern> list;
        list.reserve(68);
        auto add = [&](IocCategory cat, std::string label, std::string needle, bool boundary = false) {
            list.push_back({cat, std::move(label), text::toLowerAscii(needle), boundary});
        };

        // Webhooks / exfil
        add(IocCategory::ExfilWebhook, "Webhook Discord",        joinParts({"discord", ".com/api/", "webhooks/"}));
        add(IocCategory::ExfilWebhook, "Webhook DiscordApp",     joinParts({"discordapp", ".com/api/", "webhooks/"}));
        add(IocCategory::ExfilWebhook, "API Bot Telegram",       joinParts({"api.tele", "gram.org/", "bot"}));
        add(IocCategory::ExfilWebhook, "Webhook Slack",          joinParts({"hooks.sla", "ck.com/ser", "vices/"}));
        add(IocCategory::ExfilWebhook, "Endpoint Webhook.site",  joinParts({"web", "hook.site/"}));
        add(IocCategory::ExfilWebhook, "Endpoint Pipedream",     joinParts({".m.pipe", "dream.net"}));

        // Browser credentials / cookies
        add(IocCategory::BrowserCredentials, "Banco de senhas Chromium",          joinParts({"log", "in data"}), true);
        add(IocCategory::BrowserCredentials, "Estado/chave local Chromium",       joinParts({"loc", "al state"}), true);
        add(IocCategory::BrowserCredentials, "Dados de autofill Chromium",        joinParts({"we", "b data"}), true);
        add(IocCategory::BrowserCredentials, "Cookies de rede Chromium",          joinParts({"net", "work\\coo", "kies"}));
        add(IocCategory::BrowserCredentials, "Perfil padrão Chromium",            joinParts({"\\user ", "data\\def", "ault"}));
        add(IocCategory::BrowserCredentials, "Diretório de perfil Chrome",        joinParts({"google\\chr", "ome\\user data"}));
        add(IocCategory::BrowserCredentials, "Diretório de perfil Edge",          joinParts({"microsoft\\ed", "ge\\user data"}));
        add(IocCategory::BrowserCredentials, "Diretório de perfil Brave",         joinParts({"bravesoftware\\brave-brow", "ser\\user data"}));
        add(IocCategory::BrowserCredentials, "Diretório de perfil Opera GX",      joinParts({"opera soft", "ware\\opera gx"}));
        add(IocCategory::BrowserCredentials, "Objeto criptográfico Chromium",     joinParts({"os_", "crypt"}), true);
        add(IocCategory::BrowserCredentials, "Chave DPAPI em JSON Chromium",      joinParts({"encrypted", "_key"}), true);
        add(IocCategory::BrowserCredentials, "Banco de chaves Firefox",           joinParts({"key", "4.db"}), true);
        add(IocCategory::BrowserCredentials, "Arquivo de senhas Firefox",         joinParts({"logins", ".json"}), true);
        add(IocCategory::BrowserCredentials, "Banco de cookies Firefox",          joinParts({"cookies", ".sqlite"}), true);
        add(IocCategory::BrowserCredentials, "Consulta SQL de senhas",            joinParts({"select origin_url, ", "username_value"}));
        add(IocCategory::BrowserCredentials, "Consulta SQL de cookies",           joinParts({"encrypted_value ", "from cookies"}));

        // Discord tokens
        add(IocCategory::DiscordToken, "Armazenamento LevelDB Discord",   joinParts({"local stor", "age\\level", "db"}));
        add(IocCategory::DiscordToken, "Prefixo de token Discord cifrado",joinParts({"dqw4w", "9wgxcq:"}));
        add(IocCategory::DiscordToken, "Caminho Discord Canary",          joinParts({"\\discord", "canary\\"}));
        add(IocCategory::DiscordToken, "Caminho Discord PTB",             joinParts({"\\discord", "ptb\\"}));
        add(IocCategory::DiscordToken, "Consulta perfil Discord API",     joinParts({"discord.com/api/v", "9/users/@me"}));
        add(IocCategory::DiscordToken, "Consulta cobrança Discord API",   joinParts({"users/@me/bill", "ing/payment"}));
        add(IocCategory::DiscordToken, "Injeção no cliente Discord",      joinParts({"discord_desk", "top_core\\index.js"}));

        // Crypto wallets
        add(IocCategory::CryptoWallet, "Carteira Exodus",         joinParts({"\\exo", "dus\\exodus.wallet"}));
        add(IocCategory::CryptoWallet, "Carteira Atomic",         joinParts({"\\atom", "ic\\local storage"}));
        add(IocCategory::CryptoWallet, "Carteira Electrum",       joinParts({"\\elec", "trum\\wallets"}));
        add(IocCategory::CryptoWallet, "Extensão MetaMask",       joinParts({"nkbihfbe", "ogaeaoeh", "lefnkodbefgpgknn"}));
        add(IocCategory::CryptoWallet, "Extensão Phantom",        joinParts({"bfnaelmo", "meimhlpm", "gjnjophhpkkoljpa"}));
        add(IocCategory::CryptoWallet, "Extensão Binance Wallet", joinParts({"fhbohima", "elbohpjb", "bldcngcnapndodjp"}));
        add(IocCategory::CryptoWallet, "Extensão Coinbase",       joinParts({"hnfankno", "cfeofbdd", "gcijnmhnfnkdnaad"}));
        add(IocCategory::CryptoWallet, "Extensão Trust Wallet",   joinParts({"egjidjbp", "glichdco", "ndbcbdnbeeppgdph"}));
        add(IocCategory::CryptoWallet, "Arquivo wallet core",     joinParts({"\\wal", "let.dat"}));
        add(IocCategory::CryptoWallet, "Frase mnemônica",         joinParts({"seed ", "phrase"}), true);

        // Steam sessions
        add(IocCategory::SteamSession, "Arquivo de sessão Steam",    joinParts({"\\ss", "fn"}));
        add(IocCategory::SteamSession, "Máscara de sessão Steam",    joinParts({"ssfn", "*"}));
        add(IocCategory::SteamSession, "Lista de usuários Steam",    joinParts({"login", "users.vdf"}), true);
        add(IocCategory::SteamSession, "Configuração Steam VDF",     joinParts({"steam\\con", "fig\\config.vdf"}));

        // Script obfuscation / LOLBins
        add(IocCategory::ScriptObfuscation, "PS comando codificado",      joinParts({"-encoded", "command"}), true);
        add(IocCategory::ScriptObfuscation, "PS flag curta codificada",   joinParts({" -en", "c "}));
        add(IocCategory::ScriptObfuscation, "PS execução dinâmica",       joinParts({"invoke-", "expression"}), true);
        add(IocCategory::ScriptObfuscation, "PS chamada IEX",             joinParts({"ie", "x("}));
        add(IocCategory::ScriptObfuscation, "PS chamada IEX expandida",   joinParts({"ie", "x ("}));
        add(IocCategory::ScriptObfuscation, "WebClient carga em memória", joinParts({"download", "string("}));
        add(IocCategory::ScriptObfuscation, "WebClient carga em disco",   joinParts({"download", "file("}));
        add(IocCategory::ScriptObfuscation, "PS requisição HTTP",         joinParts({"invoke-web", "request"}), true);
        add(IocCategory::ScriptObfuscation, "Decodificação Base64",       joinParts({"frombase", "64string"}));
        add(IocCategory::ScriptObfuscation, "Carga reflexiva .NET",       joinParts({"reflection.", "assembly"}));
        add(IocCategory::ScriptObfuscation, "Janela oculta PowerShell",   joinParts({"-windowstyle ", "hidden"}));
        add(IocCategory::ScriptObfuscation, "Janela oculta curta",        joinParts({" -w ", "hidden"}));
        add(IocCategory::ScriptObfuscation, "Bypass de política PS",      joinParts({"-executionpolicy ", "bypass"}));
        add(IocCategory::ScriptObfuscation, "LOLBin certutil",            joinParts({"certutil", " -urlcache"}));
        add(IocCategory::ScriptObfuscation, "LOLBin mshta remoto",        joinParts({"mshta", " http"}));
        add(IocCategory::ScriptObfuscation, "LOLBin bitsadmin",           joinParts({"bitsadmin", " /transfer"}));
        add(IocCategory::ScriptObfuscation, "Criação de tarefa agendada", joinParts({"schtasks", " /create"}));

        // Defense evasion
        add(IocCategory::DefenseEvasion, "Exclusão do Defender",        joinParts({"add-mp", "preference"}));
        add(IocCategory::DefenseEvasion, "Parâmetro de exclusão",       joinParts({"-exclusion", "path"}));
        add(IocCategory::DefenseEvasion, "Referência bypass AMSI",      joinParts({"amsi", "initfailed"}));
        add(IocCategory::DefenseEvasion, "Referência interna AMSI",     joinParts({"amsi", "utils"}));
        add(IocCategory::DefenseEvasion, "Remoção de Shadow Copies",    joinParts({"vssadmin", " delete shadows"}));
        add(IocCategory::DefenseEvasion, "Remoção WMIC Shadow Copies",  joinParts({"shadowcopy", " delete"}));
        add(IocCategory::DefenseEvasion, "Desativação de recuperação",  joinParts({"recoveryenabled", " no"}));

        // Persistence paths
        add(IocCategory::PersistencePath, "Chave Run do Registro",      joinParts({"currentversion", "\\run"}), true);
        add(IocCategory::PersistencePath, "Chave RunOnce do Registro",  joinParts({"currentversion", "\\runonce"}), true);
        add(IocCategory::PersistencePath, "Pasta Inicializar",          joinParts({"start menu\\pro", "grams\\startup"}));
        add(IocCategory::PersistencePath, "Chave Winlogon",             joinParts({"currentversion", "\\winlogon"}));

        // Suspicious network beacons
        add(IocCategory::SuspiciousNetwork, "Consulta de IP (ipify)",   joinParts({"api.ipi", "fy.org"}));
        add(IocCategory::SuspiciousNetwork, "Consulta de IP (ipinfo)",  joinParts({"ipin", "fo.io/"}));
        add(IocCategory::SuspiciousNetwork, "Consulta de IP (AWS)",     joinParts({"checkip.amazon", "aws.com"}));
        add(IocCategory::SuspiciousNetwork, "Payload cru Pastebin",     joinParts({"paste", "bin.com/raw/"}));
        add(IocCategory::SuspiciousNetwork, "Upload Gofile",            joinParts({"api.go", "file.io/"}));
        return list;
    }();
    return patterns;
}

bool isWordChar(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') || u == '_';
}

bool containsNeedle(std::string_view hay, std::string_view needle, bool boundary) noexcept {
    size_t pos = hay.find(needle);
    while (pos != std::string_view::npos) {
        if (!boundary) return true;
        const bool leftOk = (pos == 0) || !isWordChar(hay[pos - 1]);
        const size_t end = pos + needle.size();
        const bool rightOk = (end >= hay.size()) || !isWordChar(hay[end]);
        if (leftOk && rightOk) return true;
        pos = hay.find(needle, pos + 1);
    }
    return false;
}

bool isPublicIpLiteralUrl(std::string_view lower) noexcept {
    size_t pos = lower.find("http://");
    size_t skip = 7;
    if (pos == std::string_view::npos) {
        pos = lower.find("https://");
        skip = 8;
    }
    if (pos == std::string_view::npos) return false;

    const size_t start = pos + skip;
    if (start >= lower.size() || !std::isdigit(static_cast<unsigned char>(lower[start]))) return false;

    int dots = 0, digits = 0, octet = 0;
    size_t i = start;
    for (; i < lower.size(); ++i) {
        const char c = lower[i];
        if (c >= '0' && c <= '9') {
            octet = octet * 10 + (c - '0');
            if (++digits > 3 || octet > 255) return false;
        } else if (c == '.') {
            if (digits == 0) return false;
            ++dots;
            digits = 0;
            octet = 0;
        } else if (c == '/' || c == ':' || c == '?' || c == ' ' || c == '"' || c == '\'') {
            break;
        } else {
            return false;
        }
    }
    if (dots != 3 || digits == 0) return false;
    const std::string_view host = lower.substr(start, i - start);
    return host.rfind("127.", 0) != 0 && host.rfind("0.", 0) != 0 && host != "192.168.0.1";
}

bool hasLargeBase64Blob(std::string_view raw) noexcept {
    if (raw.size() < 220) return false;
    size_t run = 0, best = 0;
    bool up = false, lo = false, dig = false;
    for (char c : raw) {
        const bool b64 = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                         (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
        if (b64) {
            if (c >= 'A' && c <= 'Z') up = true;
            if (c >= 'a' && c <= 'z') lo = true;
            if (c >= '0' && c <= '9') dig = true;
            if (++run > best) best = run;
        } else {
            run = 0;
        }
    }
    return best >= 220 && up && lo && dig;
}

inline bool isPrintable(uint8_t b) noexcept { return b >= 0x20 && b <= 0x7E; }

} // namespace

StringAnalysis extractStringsAndIocs(
    const uint8_t* data,
    size_t bufferSize,
    bool isScriptFile,
    bool wasTruncated,
    const std::vector<std::string>* extraUtf16Strings) {
    StringAnalysis out;
    out.bytesScanned = bufferSize;
    out.truncated = wasTruncated;

    const auto& patterns = builtinPatterns();
    std::array<size_t, 9> counts{};
    std::unordered_set<std::string> dedup;
    dedup.reserve(128);

    std::string lowerBuf;
    lowerBuf.reserve(kMaxRun);

    auto record = [&](IocCategory cat, const std::string& label, std::string_view raw, bool utf16) {
        if (out.iocs.size() >= kMaxIocs) return;
        const size_t ci = static_cast<size_t>(cat);
        if (ci >= counts.size() || counts[ci] >= kMaxPerCategory) return;

        const std::string display = text::clipEnd(text::trim(raw), 180);
        if (display.empty()) return;

        std::string key;
        key.reserve(label.size() + 1 + display.size());
        key.append(label);
        key.push_back('\x1f');
        key.append(text::toLowerAscii(display));
        if (!dedup.insert(std::move(key)).second) return;

        ++counts[ci];
        out.iocs.push_back({cat, label, display, utf16});
    };

    auto inspect = [&](std::string_view raw, bool utf16) {
        if (raw.size() < kMinRun) return;
        lowerBuf.resize(raw.size());
        for (size_t i = 0; i < raw.size(); ++i) {
            const unsigned char c = static_cast<unsigned char>(raw[i]);
            lowerBuf[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : static_cast<char>(c);
        }
        const std::string_view lv(lowerBuf);
        for (const auto& pat : patterns) {
            if (lv.size() >= pat.needleLower.size() && containsNeedle(lv, pat.needleLower, pat.wordBoundary)) {
                record(pat.category, pat.label, raw, utf16);
            }
        }
        if (lv.size() >= 14 && (lv.find("http://") != std::string_view::npos || lv.find("https://") != std::string_view::npos)) {
            if (isPublicIpLiteralUrl(lv)) {
                record(IocCategory::SuspiciousNetwork, "URL com IP direto", raw, utf16);
            }
        }
        if (isScriptFile && hasLargeBase64Blob(raw)) {
            record(IocCategory::ScriptObfuscation, "Bloco Base64 longo em script", raw, utf16);
        }
    };

    if (data && bufferSize >= kMinRun) {
        std::string run;
        run.reserve(kMaxRun);
        for (size_t i = 0; i < bufferSize; ++i) {
            const uint8_t b = data[i];
            if (isPrintable(b) || (isScriptFile && b == '\t')) {
                if (run.size() < kMaxRun) run.push_back(b == '\t' ? ' ' : static_cast<char>(b));
            } else {
                if (run.size() >= kMinRun) {
                    ++out.totalAsciiStrings;
                    inspect(run, false);
                }
                run.clear();
            }
        }
        if (run.size() >= kMinRun) {
            ++out.totalAsciiStrings;
            inspect(run, false);
        }

        // Step by 1 byte on mismatch so UTF-16LE strings at odd alignments are still caught.
        run.clear();
        size_t i = 0;
        while (i + 1 < bufferSize) {
            if (data[i + 1] == 0x00 && isPrintable(data[i])) {
                if (run.size() < kMaxRun) run.push_back(static_cast<char>(data[i]));
                i += 2;
            } else {
                if (run.size() >= kMinRun) {
                    ++out.totalUtf16Strings;
                    inspect(run, true);
                    run.clear();
                    i += 2;
                } else {
                    run.clear();
                    ++i;
                }
            }
        }
        if (run.size() >= kMinRun) {
            ++out.totalUtf16Strings;
            inspect(run, true);
        }
    }

    if (extraUtf16Strings) {
        for (const auto& s : *extraUtf16Strings) {
            inspect(s, true);
        }
    }

    return out;
}

} // namespace crivo::engine
