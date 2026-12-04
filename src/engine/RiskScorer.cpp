// Modular risk evaluation separated by evidence pillar so scoring logic stays inspectable.
#include "engine/RiskScorer.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <unordered_set>

namespace crivo::engine {

namespace {

struct ScoreContext {
    AnalysisResult& res;
    int positive = 0;
    int mitigator = 0;
    int dualUse = 0;
    int persistenceOrDropper = 0;
    int maliciousIntent = 0;

    std::unordered_set<std::string> injApis, dynApis, credApis, survApis;
    std::unordered_set<std::string> netApis, persApis, antiDbgApis, execApis;

    std::unordered_set<std::string> webhookRules, browserRules, discordRules, walletRules;
    std::unordered_set<std::string> steamRules, scriptRules, persistenceRules, evasionRules, networkRules;
    std::vector<std::string> webhookSamples, browserSamples, discordSamples, walletSamples;
    std::vector<std::string> steamSamples, scriptSamples, persistenceSamples, evasionSamples, networkSamples;

    bool trustedSigned = false;
    bool tamperedSig = false;
    bool packedOrHighEntropy = false;
    bool disguisedPeExt = false;
    bool fullInjectionChain = false;
    bool hasDecryptApi = false;
    bool hasMiniDump = false;
    bool hasDownloadApi = false;
    bool hasWebhook = false;
    bool hasHeavyScriptObf = false;
    bool stealerChain = false;
    bool dropperChain = false;
    int theftDomains = 0;

    void add(std::string id, std::string cat, std::string title, std::string detail, int weight, SignalClass sc) {
        if (weight > 0) positive += weight;
        if (weight < 0) mitigator += weight;
        if (weight > 0) {
            if (sc == SignalClass::DualUseCapability) ++dualUse;
            else if (sc == SignalClass::PersistenceOrDropper) ++persistenceOrDropper;
            else if (sc == SignalClass::MaliciousIntent) ++maliciousIntent;
        }
        res.evidences.push_back({std::move(id), std::move(cat), std::move(title), std::move(detail), weight, sc});
    }
};

bool hasAny(const std::unordered_set<std::string>& set, std::initializer_list<const char*> names) {
    for (const char* n : names) {
        if (set.contains(n)) return true;
    }
    return false;
}

std::vector<std::string> sortedList(const std::unordered_set<std::string>& set) {
    std::vector<std::string> out(set.begin(), set.end());
    std::sort(out.begin(), out.end());
    return out;
}

void collectSignals(ScoreContext& ctx) {
    for (const auto& imp : ctx.res.pe.imports) {
        if (imp.byOrdinal) continue;
        switch (imp.category) {
            case ApiCategory::ProcessInjection:  ctx.injApis.insert(imp.functionName); break;
            case ApiCategory::DynamicResolution: ctx.dynApis.insert(imp.functionName); break;
            case ApiCategory::CredentialAccess:  ctx.credApis.insert(imp.functionName); break;
            case ApiCategory::Surveillance:      ctx.survApis.insert(imp.functionName); break;
            case ApiCategory::NetworkExfil:      ctx.netApis.insert(imp.functionName); break;
            case ApiCategory::PersistenceApi:    ctx.persApis.insert(imp.functionName); break;
            case ApiCategory::EvasionAntiDebug:  ctx.antiDbgApis.insert(imp.functionName); break;
            case ApiCategory::ProcessExecution:  ctx.execApis.insert(imp.functionName); break;
            case ApiCategory::Normal: break;
        }
    }

    for (const auto& ioc : ctx.res.strings.iocs) {
        switch (ioc.category) {
            case IocCategory::ExfilWebhook:
                if (ctx.webhookRules.insert(ioc.ruleName).second) ctx.webhookSamples.push_back(ioc.value);
                break;
            case IocCategory::BrowserCredentials:
                if (ctx.browserRules.insert(ioc.ruleName).second) ctx.browserSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::DiscordToken:
                if (ctx.discordRules.insert(ioc.ruleName).second) ctx.discordSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::CryptoWallet:
                if (ctx.walletRules.insert(ioc.ruleName).second) ctx.walletSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::SteamSession:
                if (ctx.steamRules.insert(ioc.ruleName).second) ctx.steamSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::ScriptObfuscation:
                if (ctx.scriptRules.insert(ioc.ruleName).second) ctx.scriptSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::PersistencePath:
                if (ctx.persistenceRules.insert(ioc.ruleName).second) ctx.persistenceSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::DefenseEvasion:
                if (ctx.evasionRules.insert(ioc.ruleName).second) ctx.evasionSamples.push_back(ioc.ruleName);
                break;
            case IocCategory::SuspiciousNetwork:
                if (ctx.networkRules.insert(ioc.ruleName).second) ctx.networkSamples.push_back(ioc.ruleName);
                break;
        }
    }
}

void scoreSignature(ScoreContext& ctx) {
    const auto& sig = ctx.res.signature;
    ctx.trustedSigned = (sig.status == SignatureStatus::ValidTrustedVendor);
    ctx.tamperedSig = (sig.status == SignatureStatus::InvalidTampered);

    if (ctx.trustedSigned) {
        ctx.add("SIG-TRUSTED", "Assinatura", "Assinado por editor conhecido",
                sig.signerName + (sig.isCatalogSigned ? " (catálogo Windows)" : " (embutida)"),
                -45, SignalClass::BenignMitigator);
    } else if (sig.status == SignatureStatus::ValidOther) {
        ctx.add("SIG-VALID", "Assinatura", "Assinatura Authenticode válida",
                sig.signerName.empty() ? sig.statusDetail : sig.signerName,
                -18, SignalClass::BenignMitigator);
    } else if (ctx.tamperedSig) {
        ctx.add("SIG-TAMPERED", "Assinatura", "Assinatura inválida ou adulterada",
                sig.statusDetail, 28, SignalClass::PersistenceOrDropper);
    } else if (sig.status == SignatureStatus::ExpiredOrUntrustedRoot) {
        ctx.add("SIG-UNTRUSTED", "Assinatura", "Certificado expirado ou cadeia desconhecida",
                sig.statusDetail, 8, SignalClass::DualUseCapability);
    }
}

void scoreZoneOrigin(ScoreContext& ctx) {
    const auto& z = ctx.res.zone;
    if (!z.present || !z.fromInternet || ctx.trustedSigned) return;

    const bool execTarget = ctx.res.pe.isPe || ctx.res.isScript || ctx.res.archive.isArchive;
    if (!execTarget) return;

    std::string origin = z.sourceTag.empty() ? z.zoneLabel : (z.zoneLabel + " (" + z.sourceTag + ")");
    if (!z.hostUrl.empty() && z.hostUrl != "about:internet") {
        origin += " - " + text::clipEnd(z.hostUrl, 96);
    }
    const int weight = z.fromUntrustedHost ? 8 : 4;
    ctx.add("MOTW-WEB", "Origem NTFS", "Arquivo baixado da internet sem assinatura oficial",
            origin, weight, SignalClass::DualUseCapability);
}

void scorePeStructure(ScoreContext& ctx) {
    const auto& pe = ctx.res.pe;
    if (!pe.isPe) return;

    const std::string& ext = ctx.res.extension;
    const bool allowedNonStd = ext.empty() || winpath::isPeExtension(ext) ||
                               ext == ".tmp" || ext == ".bin" || ext == ".pyd" ||
                               ext == ".node" || ext == ".asi" || ext == ".plugin";
    if (!allowedNonStd) {
        ctx.disguisedPeExt = true;
        ctx.add("PE-EXT", "Estrutura PE", "Executável salvo com extensão diferente",
                "Cabeçalho MZ/PE válido usando extensão '" + ext + "'", 16, SignalClass::PersistenceOrDropper);
    }

    if (pe.hasPackerSignature) {
        ctx.packedOrHighEntropy = true;
        ctx.add("PE-PACKER", "Empacotamento", "Seção típica de packer ou protetor",
                pe.detectedPacker + " (comum em DRM, anti-cheat e mods)", 16, SignalClass::DualUseCapability);
    }

    double maxExecEnt = 0.0;
    std::string maxExecName;
    for (const auto& s : pe.sections) {
        if (s.isExecutable && s.rawSize >= 1024 && s.entropy > maxExecEnt) {
            maxExecEnt = s.entropy;
            maxExecName = s.name;
        }
    }

    char buf[128]{};
    if (maxExecEnt >= 7.2) {
        ctx.packedOrHighEntropy = true;
        std::snprintf(buf, sizeof(buf), "Seção '%s' com entropia %.2f / 8.00", maxExecName.c_str(), maxExecEnt);
        ctx.add("PE-ENT-HIGH", "Entropia", "Alta entropia em seção executável", buf, 14, SignalClass::DualUseCapability);
    } else if (maxExecEnt >= 6.8) {
        std::snprintf(buf, sizeof(buf), "Seção '%s' com entropia %.2f / 8.00", maxExecName.c_str(), maxExecEnt);
        ctx.add("PE-ENT-MOD", "Entropia", "Entropia elevada em seção executável", buf, 6, SignalClass::DualUseCapability);
    } else if (pe.maxSectionEntropy >= 7.6) {
        ctx.packedOrHighEntropy = true;
        std::snprintf(buf, sizeof(buf), "Maior seção: %.2f / 8.00 (dados comprimidos ou cifrados)", pe.maxSectionEntropy);
        ctx.add("PE-ENT-DATA", "Entropia", "Seção de dados muito comprimida", buf, 8, SignalClass::DualUseCapability);
    }

    if (pe.hasRwxSection) {
        ctx.add("PE-RWX", "Estrutura PE", "Seção com permissão RWX simultânea",
                "Permite código automodificável (packers, JITs e loaders)", 10, SignalClass::DualUseCapability);
    }
    if (pe.entryPointOutsideCode) {
        std::snprintf(buf, sizeof(buf), "Entry Point em RVA 0x%08X fora da seção .text", pe.entryPointRva);
        ctx.add("PE-EP", "Estrutura PE", "Ponto de entrada fora de seção padrão", buf, 8, SignalClass::DualUseCapability);
    }
    if (pe.hasTlsCallbacks) {
        ctx.add("PE-TLS", "Estrutura PE", "TLS Callbacks presentes",
                "Código executado antes do Entry Point", 5, SignalClass::DualUseCapability);
    }
    if (!pe.isDotNet && !pe.isDriver && pe.imports.size() <= 6 && pe.maxSectionEntropy >= 6.8 && ctx.res.fileSize >= 16384) {
        ctx.add("PE-TINY-IAT", "Imports", "Tabela de imports muito curta em binário ofuscado",
                std::to_string(pe.imports.size()) + " funções visíveis; provável carga dinâmica", 10, SignalClass::DualUseCapability);
    }
    if (pe.hasOverlay && pe.overlaySize >= 256 * 1024 && pe.overlayEntropy >= 7.2) {
        std::snprintf(buf, sizeof(buf), "%s anexados com entropia %.2f (comum em instaladores)",
                      text::formatBytes(pe.overlaySize).c_str(), pe.overlayEntropy);
        ctx.add("PE-OVERLAY", "Estrutura PE", "Overlay grande e de alta entropia", buf, 6, SignalClass::DualUseCapability);
    }
}

void scoreDotNet(ScoreContext& ctx) {
    const auto& dn = ctx.res.dotNet;
    if (!dn.parsed) return;

    if (dn.hasObfuscatorHint) {
        ctx.packedOrHighEntropy = true;
        ctx.add("CLR-OBF", ".NET", "Indício de ofuscador ou empacotador .NET",
                dn.obfuscatorName, 12, SignalClass::DualUseCapability);
    }

    bool hasDpapi = false, hasAes = false, hasNet = false, hasSql = false;
    for (const auto& t : dn.suspiciousTypes) {
        if (t.find("ProtectedData") != std::string::npos || t.find("CryptUnprotectData") != std::string::npos) hasDpapi = true;
        if (t.find("AesGcm") != std::string::npos) hasAes = true;
        if (t.find("WebClient") != std::string::npos || t.find("HttpClient") != std::string::npos) hasNet = true;
        if (t.find("SQLite") != std::string::npos || t.find("Sqlite") != std::string::npos) hasSql = true;
    }
    if (hasDpapi) ctx.hasDecryptApi = true;

    if (hasDpapi && (hasAes || hasSql) && hasNet) {
        ctx.add("CLR-STEALER-REFS", ".NET", "Combinação de tipos .NET de leitura e envio de dados",
                text::joinPreview(dn.suspiciousTypes, 6), 16, SignalClass::PersistenceOrDropper);
    } else if (dn.suspiciousTypes.size() >= 4) {
        ctx.add("CLR-REFS", ".NET", "Referências gerenciadas sensíveis no #Strings",
                text::joinPreview(dn.suspiciousTypes, 6), 8, SignalClass::DualUseCapability);
    }
}

void scoreImports(ScoreContext& ctx) {
    const bool openProc = hasAny(ctx.injApis, {"OpenProcess", "NtOpenProcess", "ZwOpenProcess"});
    const bool allocEx = hasAny(ctx.injApis, {"VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"});
    const bool writeMem = hasAny(ctx.injApis, {"WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"});
    const bool remoteExec = hasAny(ctx.injApis, {
        "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
        "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread",
        "SetThreadContext", "NtSetContextThread"
    });
    const bool hollow = hasAny(ctx.injApis, {"NtUnmapViewOfSection", "ZwUnmapViewOfSection"});

    ctx.fullInjectionChain = (allocEx && writeMem && remoteExec) || (hollow && writeMem);
    if (ctx.fullInjectionChain) {
        ctx.add("API-INJ", "Imports", "Cadeia de APIs de injeção em processo",
                text::joinPreview(sortedList(ctx.injApis)) + " (uso duplo: injectors, mods, overlays, debuggers)",
                22, SignalClass::DualUseCapability);
    } else if (ctx.injApis.size() >= 2 && (allocEx || writeMem || remoteExec || hollow)) {
        ctx.add("API-INJ-PART", "Imports", "APIs parciais de memória remota",
                text::joinPreview(sortedList(ctx.injApis)), 12, SignalClass::DualUseCapability);
    } else if (openProc && ctx.injApis.size() == 1) {
        ctx.add("API-OPENPROC", "Imports", "Importa OpenProcess",
                "Sinal isolado comum em utilitários", 3, SignalClass::DualUseCapability);
    }

    if (ctx.packedOrHighEntropy &&
        hasAny(ctx.dynApis, {"GetProcAddress", "LdrGetProcedureAddress"}) &&
        hasAny(ctx.dynApis, {"VirtualProtect", "NtProtectVirtualMemory"})) {
        ctx.add("API-DYN", "Imports", "GetProcAddress + VirtualProtect em binário empacotado",
                "Padrão típico de desempacotamento em memória", 6, SignalClass::DualUseCapability);
    }

    if (ctx.antiDbgApis.size() >= 2) {
        ctx.add("API-ANTIDBG", "Imports", "APIs de anti-debug",
                text::joinPreview(sortedList(ctx.antiDbgApis)), 6, SignalClass::DualUseCapability);
    }

    if (hasAny(ctx.survApis, {"SetWindowsHookExA", "SetWindowsHookExW"}) &&
        hasAny(ctx.survApis, {"GetAsyncKeyState", "GetKeyboardState"})) {
        ctx.add("API-KEYHOOK", "Imports", "APIs de hook e leitura de teclado",
                text::joinPreview(sortedList(ctx.survApis)) + " (macros, hotkeys ou keyloggers)",
                10, SignalClass::DualUseCapability);
    }

    if (hasAny(ctx.credApis, {
            "CryptUnprotectData", "CredEnumerateA", "CredEnumerateW",
            "CredReadA", "CredReadW", "LsaRetrievePrivateData",
            "VaultEnumerateItems", "VaultGetItem"})) {
        ctx.hasDecryptApi = true;
    }
    ctx.hasMiniDump = ctx.credApis.contains("MiniDumpWriteDump");
    ctx.hasDownloadApi = hasAny(ctx.netApis, {
        "URLDownloadToFileA", "URLDownloadToFileW",
        "URLDownloadToCacheFileA", "URLDownloadToCacheFileW"
    });

    if (ctx.hasDownloadApi && !ctx.execApis.empty()) {
        ctx.add("API-DLEXEC", "Imports", "Download e execução direta",
                "URLDownloadToFile junto com CreateProcess/ShellExecute", 16, SignalClass::PersistenceOrDropper);
    }
    if (ctx.hasMiniDump && !ctx.fullInjectionChain && ctx.browserRules.empty()) {
        ctx.add("API-DUMP", "Imports", "Importa MiniDumpWriteDump",
                "Comum em geradores de crash report", 4, SignalClass::DualUseCapability);
    }
}

void scoreIocs(ScoreContext& ctx) {
    ctx.hasWebhook = !ctx.webhookRules.empty();
    if (ctx.hasWebhook) {
        ctx.add("IOC-WEBHOOK", "Exfiltração", "URL de webhook ou bot embutida",
                text::joinPreview(ctx.webhookSamples, 3), 38, SignalClass::MaliciousIntent);
    }

    if (ctx.browserRules.size() >= 2 || (!ctx.browserRules.empty() && (ctx.hasDecryptApi || ctx.hasWebhook))) {
        ++ctx.theftDomains;
        ctx.add("IOC-BROWSER", "Credenciais", "Alvos de senhas ou cookies de navegadores",
                text::joinPreview(ctx.browserSamples), ctx.browserRules.size() >= 4 ? 32 : 26, SignalClass::MaliciousIntent);
    } else if (!ctx.browserRules.empty()) {
        ctx.add("IOC-BROWSER-1", "Credenciais", "Referência isolada a arquivo de navegador",
                text::joinPreview(ctx.browserSamples), 8, SignalClass::DualUseCapability);
    }

    const bool tokenSpecific = ctx.discordRules.contains("Prefixo de token Discord cifrado") ||
                               ctx.discordRules.contains("Injeção no cliente Discord") ||
                               ctx.discordRules.contains("Consulta cobrança Discord API");
    if (ctx.discordRules.size() >= 2 || tokenSpecific || (!ctx.discordRules.empty() && (ctx.hasDecryptApi || ctx.hasWebhook))) {
        ++ctx.theftDomains;
        ctx.add("IOC-DISCORD", "Credenciais", "Padrões de coleta ou injeção no Discord",
                text::joinPreview(ctx.discordSamples), tokenSpecific ? 32 : 24, SignalClass::MaliciousIntent);
    } else if (!ctx.discordRules.empty()) {
        ctx.add("IOC-DISCORD-1", "Strings", "Referência isolada a LevelDB/Discord",
                text::joinPreview(ctx.discordSamples), 7, SignalClass::DualUseCapability);
    }

    if (ctx.walletRules.size() >= 2 || (!ctx.walletRules.empty() && (ctx.hasWebhook || !ctx.browserRules.empty() || !ctx.discordRules.empty()))) {
        ++ctx.theftDomains;
        ctx.add("IOC-WALLET", "Carteiras", "Múltiplos alvos de carteiras cripto",
                text::joinPreview(ctx.walletSamples), ctx.walletRules.size() >= 4 ? 32 : 24, SignalClass::MaliciousIntent);
    } else if (!ctx.walletRules.empty()) {
        ctx.add("IOC-WALLET-1", "Strings", "Referência isolada a carteira cripto",
                text::joinPreview(ctx.walletSamples), 8, SignalClass::DualUseCapability);
    }

    if (ctx.steamRules.size() >= 2 || (!ctx.steamRules.empty() && (ctx.hasWebhook || ctx.theftDomains > 0))) {
        ++ctx.theftDomains;
        ctx.add("IOC-STEAM", "Sessão Steam", "Referências a arquivos de sessão Steam",
                text::joinPreview(ctx.steamSamples), 18, SignalClass::MaliciousIntent);
    }

    if (ctx.hasDecryptApi && (ctx.theftDomains > 0 || ctx.hasWebhook)) {
        const auto list = sortedList(ctx.credApis);
        ctx.add("API-DPAPI", "Credenciais", "Descriptografia DPAPI ligada a alvos de senhas",
                list.empty() ? "ProtectedData (.NET)" : text::joinPreview(list), 16, SignalClass::MaliciousIntent);
    } else if (ctx.hasDecryptApi && !ctx.credApis.empty()) {
        ctx.add("API-DPAPI-1", "Imports", "Usa DPAPI / Windows Vault (isolado)",
                "Comum em apps que protegem preferências locais", 4, SignalClass::DualUseCapability);
    }

    ctx.hasHeavyScriptObf =
        ctx.scriptRules.size() >= 3 ||
        (ctx.scriptRules.contains("PS comando codificado") && ctx.scriptRules.size() >= 2) ||
        (ctx.scriptRules.contains("PS flag curta codificada") && ctx.scriptRules.size() >= 2) ||
        ((ctx.scriptRules.contains("WebClient carga em memória") || ctx.scriptRules.contains("WebClient carga em disco")) &&
         (ctx.scriptRules.contains("PS execução dinâmica") || ctx.scriptRules.contains("PS chamada IEX") ||
          ctx.scriptRules.contains("PS chamada IEX expandida") || ctx.scriptRules.contains("Janela oculta PowerShell") ||
          ctx.scriptRules.contains("Janela oculta curta")));

    if (ctx.hasHeavyScriptObf) {
        ctx.add("IOC-SCRIPT", "Script", "Cadeia ofuscada ou download-exec em script",
                text::joinPreview(ctx.scriptSamples), 34, SignalClass::MaliciousIntent);
    } else if (!ctx.scriptRules.empty()) {
        ctx.add("IOC-SCRIPT-1", "Script", "Indicadores de script ou LOLBin",
                text::joinPreview(ctx.scriptSamples), ctx.scriptRules.size() >= 2 ? 18 : 10, SignalClass::PersistenceOrDropper);
    }

    if (!ctx.evasionRules.empty()) {
        ctx.add("IOC-EVASION", "Evasão", "Comandos contra defesas do Windows",
                text::joinPreview(ctx.evasionSamples), ctx.evasionRules.size() >= 2 ? 40 : 30, SignalClass::MaliciousIntent);
    }
    if (!ctx.persistenceRules.empty()) {
        const bool canWrite = !ctx.persApis.empty() || ctx.res.isScript;
        ctx.add("IOC-PERSIST", "Persistência",
                canWrite ? "Referência a inicialização com escrita" : "Referência a chave/pasta de inicialização",
                text::joinPreview(ctx.persistenceSamples), canWrite ? 16 : 9, SignalClass::PersistenceOrDropper);
    }
    if (!ctx.networkRules.empty()) {
        ctx.add("IOC-NET", "Rede", "Endereços de IP lookup, paste ou IP direto",
                text::joinPreview(ctx.networkSamples), ctx.networkRules.size() >= 2 ? 15 : 9, SignalClass::PersistenceOrDropper);
    }
}

void scoreExternalRules(ScoreContext& ctx) {
    for (const auto& hit : ctx.res.ruleHits) {
        ctx.add(hit.id, "Regra JSON", hit.name + " [" + hit.family + "]",
                "Arquivo " + hit.sourceFile + " | termos: " + text::joinPreview(hit.matchedTerms, 5),
                hit.weight, hit.signalClass);
    }
}

void scoreArchive(ScoreContext& ctx) {
    const auto& ar = ctx.res.archive;
    if (!ar.isArchive) return;

    if (ar.highestMemberScore >= 50) {
        ctx.add("ARC-MEMBER", "Pacote " + ar.format, "Arquivo interno com pontuação alta",
                ar.highestMemberName + " (score " + std::to_string(ar.highestMemberScore) + ")",
                ar.highestMemberScore >= 75 ? 65 : 42, SignalClass::MaliciousIntent);
    } else if (ar.highestMemberScore >= 20) {
        ctx.add("ARC-TOOL", "Pacote " + ar.format, "Ferramenta ou binário empacotado dentro do arquivo",
                ar.highestMemberName + " (score " + std::to_string(ar.highestMemberScore) + ")",
                ar.highestMemberScore, SignalClass::DualUseCapability);
    }

    if (ar.doubleExtensionCount > 0) {
        ctx.add("ARC-DBL-EXT", "Pacote " + ar.format, "Extensão dupla enganosa dentro do ZIP",
                std::to_string(ar.doubleExtensionCount) + " entrada(s) (ex.: documento.pdf.exe)",
                36, SignalClass::MaliciousIntent);
    }
    if (ar.encryptedExecutables > 0) {
        ctx.add("ARC-ENC-EXE", "Pacote " + ar.format, "Executável ou script protegido por senha",
                std::to_string(ar.encryptedExecutables) + " entrada(s) cifrada(s), técnica comum para burlar análise",
                26, SignalClass::PersistenceOrDropper);
    }
    if (ar.zipBombGuarded) {
        ctx.add("ARC-RATIO", "Pacote " + ar.format, "Taxa de compressão fora do padrão",
                "Extração interrompida pela proteção contra zip-bomb", 18, SignalClass::PersistenceOrDropper);
    }
}

void applySynergies(ScoreContext& ctx) {
    const bool hasNet = !ctx.netApis.empty() || !ctx.networkRules.empty();
    ctx.stealerChain = (ctx.theftDomains >= 1) && (ctx.hasWebhook || (hasNet && ctx.hasDecryptApi));
    if (ctx.stealerChain) {
        ctx.add("SYN-STEALER", "Correlação", "Cadeia de coleta de credenciais + envio",
                std::to_string(ctx.theftDomains) + " domínio(s) de dados junto com canal de rede",
                ctx.hasWebhook ? 26 : 18, SignalClass::MaliciousIntent);
    }
    if (ctx.theftDomains >= 2) {
        ctx.add("SYN-MULTI", "Correlação", "Múltiplos tipos de credenciais visados",
                std::to_string(ctx.theftDomains) + " categorias (navegadores, Discord, carteiras ou Steam)",
                16, SignalClass::MaliciousIntent);
    }
    ctx.dropperChain = (!ctx.scriptRules.empty() || ctx.hasDownloadApi) &&
                       (!ctx.persistenceRules.empty() || !ctx.evasionRules.empty() || ctx.hasWebhook);
    if (ctx.dropperChain) {
        ctx.add("SYN-DROPPER", "Correlação", "Download/ofuscação combinado com persistência ou evasão",
                "Padrão típico de dropper de primeiro estágio", 20, SignalClass::MaliciousIntent);
    }
    if (ctx.packedOrHighEntropy && (ctx.hasWebhook || ctx.theftDomains >= 1 || !ctx.evasionRules.empty())) {
        ctx.add("SYN-PACKED", "Correlação", "Packer/alta entropia com IOCs maliciosos",
                "Ofuscação cobrindo sinais de envio ou evasão", 12, SignalClass::MaliciousIntent);
    }
    if (ctx.fullInjectionChain && (ctx.theftDomains >= 1 || ctx.hasWebhook || !ctx.evasionRules.empty() || ctx.hasMiniDump)) {
        ctx.add("SYN-INJ", "Correlação", "Injeção de processo com sinais de coleta ou evasão",
                "Contexto hostil eleva o peso das APIs remotas", 14, SignalClass::MaliciousIntent);
    }
}

int applyCaps(ScoreContext& ctx, Sensitivity sensitivity) {
    double mult = 1.0;
    if (sensitivity == Sensitivity::Conservative) {
        mult = 0.88;
    } else if (sensitivity == Sensitivity::Aggressive) {
        mult = (ctx.maliciousIntent > 0 || ctx.persistenceOrDropper >= 2) ? 1.15 : 1.04;
    }

    ctx.res.rawScore = static_cast<int>(std::lround(ctx.positive * mult)) + ctx.mitigator;
    int score = std::clamp(ctx.res.rawScore, 0, 100);

    // Dual-use capabilities alone (injectors, packers, debuggers) never escalate past ToolInfo.
    if (ctx.maliciousIntent == 0 && !ctx.tamperedSig) {
        if (ctx.persistenceOrDropper == 0 && score > 44) {
            score = 44;
            ctx.res.antiFpCapped = true;
            ctx.add("AFP-DUALUSE", "Anti-FP", "Teto informativo aplicado (máx. 44)",
                    "Só apareceram sinais de uso duplo (memória remota, packer ou entropia), sem roubo nem envio de dados.",
                    0, SignalClass::AntiFalsePositiveCap);
        } else if (ctx.persistenceOrDropper == 1 && !ctx.disguisedPeExt &&
                   sensitivity != Sensitivity::Aggressive && score > 48) {
            score = 48;
            ctx.res.antiFpCapped = true;
            ctx.add("AFP-SINGLE", "Anti-FP", "Pontuação contida (sem sinais combinados)",
                    "Um indicador isolado de persistência ou rede não promove o arquivo a suspeito.",
                    0, SignalClass::AntiFalsePositiveCap);
        }
    }

    // Legitimate browsers, Discord and Steam touch their own local credential files.
    if (ctx.trustedSigned && !ctx.tamperedSig && !ctx.hasWebhook &&
        ctx.evasionRules.empty() && ctx.res.ruleHits.empty() && ctx.theftDomains <= 2 && score > 18) {
        score = 18;
        ctx.res.antiFpCapped = true;
        ctx.add("AFP-SIGNED", "Anti-FP", "Mitigado por assinatura oficial válida",
                "Editor verificado (" + ctx.res.signature.signerName + "), sem adulteração nem webhook.",
                0, SignalClass::AntiFalsePositiveCap);
    }

    return std::clamp(score, 0, 100);
}

void assignVerdict(ScoreContext& ctx) {
    auto& r = ctx.res;
    if (r.riskScore >= 75) {
        r.verdict = Verdict::ConfirmedThreat;
        if (ctx.stealerChain || ctx.theftDomains >= 2 || (ctx.hasWebhook && ctx.theftDomains >= 1)) {
            r.classification = "InfoStealer / Grabber";
        } else if (!ctx.evasionRules.empty() && ctx.evasionRules.contains("Remoção de Shadow Copies")) {
            r.classification = "Ransomware / Destrutivo";
        } else if (ctx.dropperChain || ctx.hasHeavyScriptObf) {
            r.classification = "Dropper / Loader";
        } else if (!r.ruleHits.empty()) {
            r.classification = "Regra: " + r.ruleHits[0].family;
        } else {
            r.classification = "Trojan / Multi-sinal";
        }
    } else if (r.riskScore >= 50) {
        r.verdict = Verdict::Suspicious;
        if (ctx.hasWebhook || ctx.theftDomains >= 1) r.classification = "Possível stealer";
        else if (ctx.hasHeavyScriptObf || !ctx.scriptRules.empty() || ctx.hasDownloadApi) r.classification = "Script / Dropper suspeito";
        else if (ctx.tamperedSig) r.classification = "Assinatura adulterada";
        else if (r.archive.isArchive) r.classification = "Pacote suspeito";
        else r.classification = "Comportamento suspeito";
    } else if (r.riskScore >= 20) {
        r.verdict = Verdict::ToolInfo;
        if (ctx.fullInjectionChain || ctx.injApis.size() >= 2) {
            r.classification = ctx.packedOrHighEntropy ? "Injector empacotado" : "Ferramenta / Injector";
        } else if (r.pe.hasPackerSignature) {
            r.classification = "Empacotado (" + r.pe.detectedPacker + ")";
        } else if (r.dotNet.hasObfuscatorHint) {
            r.classification = ".NET ofuscado (" + r.dotNet.obfuscatorName + ")";
        } else if (ctx.packedOrHighEntropy) {
            r.classification = "Alta entropia / empacotado";
        } else {
            r.classification = "Ferramenta / uso duplo";
        }
    } else {
        r.verdict = Verdict::Clean;
        r.classification = ctx.trustedSigned ? "Oficial verificado" : "Sem sinais relevantes";
    }

    if (r.evidences.empty()) {
        r.summary = "Nenhum sinal suspeito ou de uso duplo encontrado.";
        return;
    }

    std::string topTitle;
    int topWeight = 0;
    for (const auto& ev : r.evidences) {
        if (ev.weight > topWeight) {
            topWeight = ev.weight;
            topTitle = ev.title;
        }
    }
    if (r.verdict == Verdict::Clean && ctx.trustedSigned) {
        r.summary = "Assinado por " + r.signature.signerName + ".";
    } else if (topWeight > 0) {
        r.summary = topTitle + " (" + std::to_string(r.evidences.size()) + " evidências).";
    } else {
        r.summary = "Sem evidências de risco.";
    }
}

} // namespace

void evaluateRisk(AnalysisResult& result, Sensitivity sensitivity) {
    result.evidences.clear();
    result.antiFpCapped = false;
    result.rawScore = 0;
    result.riskScore = 0;

    ScoreContext ctx{result};
    collectSignals(ctx);
    scoreSignature(ctx);
    scoreZoneOrigin(ctx);
    scorePeStructure(ctx);
    scoreDotNet(ctx);
    scoreImports(ctx);
    scoreIocs(ctx);
    scoreExternalRules(ctx);
    scoreArchive(ctx);
    applySynergies(ctx);
    result.riskScore = applyCaps(ctx, sensitivity);
    assignVerdict(ctx);
}

} // namespace crivo::engine
