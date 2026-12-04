// Formats Raio-X findings as structured JSON or readable Markdown reports.
#include "core/ReportExporter.hpp"
#include "core/Text.hpp"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace crivo::report {

using nlohmann::json;

bool exportJson(const AnalysisResult& a, const std::string& outPathUtf8, std::string* outError) {
    json sections = json::array();
    for (const auto& s : a.pe.sections) {
        sections.push_back({
            {"name", s.name},
            {"virtualAddress", s.virtualAddress},
            {"virtualSize", s.virtualSize},
            {"rawSize", s.rawSize},
            {"entropy", s.entropy},
            {"read", s.isReadable},
            {"write", s.isWritable},
            {"exec", s.isExecutable},
            {"note", s.note}
        });
    }

    json evidences = json::array();
    for (const auto& e : a.evidences) {
        evidences.push_back({
            {"ruleId", e.ruleId},
            {"category", e.category},
            {"title", e.title},
            {"detail", e.detail},
            {"weight", e.weight}
        });
    }

    json iocs = json::array();
    for (const auto& i : a.strings.iocs) {
        iocs.push_back({
            {"category", iocCategoryLabel(i.category)},
            {"rule", i.ruleName},
            {"encoding", i.isUtf16 ? "UTF-16LE" : "ASCII"},
            {"value", i.value}
        });
    }

    json ruleHits = json::array();
    for (const auto& rh : a.ruleHits) {
        ruleHits.push_back({
            {"id", rh.id},
            {"name", rh.name},
            {"family", rh.family},
            {"sourceFile", rh.sourceFile},
            {"weight", rh.weight},
            {"matchedTerms", rh.matchedTerms}
        });
    }

    json imports = json::array();
    for (const auto& imp : a.pe.imports) {
        if (imp.category == ApiCategory::Normal) continue;
        imports.push_back({
            {"dll", imp.dllName},
            {"function", imp.functionName},
            {"category", apiCategoryLabel(imp.category)}
        });
    }

    json archiveEntries = json::array();
    for (const auto& ae : a.archive.entries) {
        archiveEntries.push_back({
            {"name", ae.name},
            {"uncompressedSize", ae.uncompressedSize},
            {"encrypted", ae.encrypted},
            {"doubleExtension", ae.doubleExtension},
            {"riskScore", ae.riskScore},
            {"note", ae.note}
        });
    }

    json doc = {
        {"generator", std::string("Crivo ") + kAppVersion},
        {"analyzedAt", text::formatUnixTime(a.analyzedAtUnix)},
        {"file", {
            {"name", a.fileName},
            {"path", a.filePath},
            {"sizeBytes", a.fileSize},
            {"sha256", a.sha256},
            {"entropy", a.fileEntropy}
        }},
        {"verdict", {
            {"label", verdictLongLabel(a.verdict)},
            {"riskScore", a.riskScore},
            {"rawScore", a.rawScore},
            {"classification", a.classification},
            {"antiFpCapped", a.antiFpCapped},
            {"summary", a.summary}
        }},
        {"signature", {
            {"status", signatureLabel(a.signature.status)},
            {"catalogSigned", a.signature.isCatalogSigned},
            {"signer", a.signature.signerName},
            {"issuer", a.signature.issuerName},
            {"detail", a.signature.statusDetail}
        }},
        {"zoneIdentifier", {
            {"present", a.zone.present},
            {"zoneId", a.zone.zoneId},
            {"label", a.zone.zoneLabel},
            {"sourceTag", a.zone.sourceTag},
            {"referrerUrl", a.zone.referrerUrl},
            {"hostUrl", a.zone.hostUrl}
        }},
        {"pe", {
            {"isPe", a.pe.isPe},
            {"architecture", a.pe.architectureLabel},
            {"subsystem", a.pe.subsystemLabel},
            {"compiledUtc", text::formatPeTime(a.pe.timeDateStamp)},
            {"dotNet", a.pe.isDotNet},
            {"packer", a.pe.detectedPacker},
            {"aslr", a.pe.hasAslr},
            {"dep", a.pe.hasDep},
            {"cfg", a.pe.hasCfg},
            {"sections", std::move(sections)},
            {"sensitiveImports", std::move(imports)}
        }},
        {"dotNet", {
            {"parsed", a.dotNet.parsed},
            {"runtime", a.dotNet.runtimeVersion},
            {"userStrings", a.dotNet.userStringCount},
            {"obfuscator", a.dotNet.obfuscatorName},
            {"suspiciousTypes", a.dotNet.suspiciousTypes}
        }},
        {"archive", {
            {"isArchive", a.archive.isArchive},
            {"format", a.archive.format},
            {"totalEntries", a.archive.totalEntries},
            {"entries", std::move(archiveEntries)}
        }},
        {"ruleHits", std::move(ruleHits)},
        {"evidences", std::move(evidences)},
        {"iocs", std::move(iocs)}
    };

    std::ofstream ofs(std::filesystem::path(text::toWide(outPathUtf8)), std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        if (outError) *outError = "Não foi possível abrir o arquivo de destino.";
        return false;
    }
    ofs << doc.dump(2);
    return ofs.good();
}

bool exportMarkdown(const AnalysisResult& a, const std::string& outPathUtf8, std::string* outError) {
    std::ostringstream os;
    char num[64]{};

    os << "# Relatório Crivo: " << a.fileName << "\n\n";
    os << "- Gerado em: " << text::formatUnixTime(a.analyzedAtUnix) << " (Crivo " << kAppVersion << ")\n";
    os << "- Veredito: **" << verdictLongLabel(a.verdict) << "** (" << a.riskScore << "/100)\n";
    os << "- Classificação: " << a.classification << "\n";
    if (a.antiFpCapped) {
        os << "- Regra anti-falso positivo: aplicada (pontuação bruta " << a.rawScore << ")\n";
    }
    os << "- Caminho: `" << a.filePath << "`\n";
    os << "- SHA-256: `" << a.sha256 << "`\n";
    os << "- Tamanho: " << text::formatBytes(a.fileSize) << " (" << a.fileSize << " bytes)\n";
    std::snprintf(num, sizeof(num), "%.3f / 8.000", a.fileEntropy);
    os << "- Entropia global: " << num << "\n";
    os << "- Assinatura: " << signatureLabel(a.signature.status);
    if (!a.signature.signerName.empty()) {
        os << " (" << a.signature.signerName << (a.signature.isCatalogSigned ? ", catálogo" : ", embutida") << ")";
    }
    os << "\n";

    if (a.zone.present) {
        os << "- Origem NTFS (Zone.Identifier): Zona " << a.zone.zoneId << " (" << a.zone.zoneLabel << ")";
        if (!a.zone.sourceTag.empty()) os << " [" << a.zone.sourceTag << "]";
        os << "\n";
        if (!a.zone.hostUrl.empty()) os << "  - HostUrl: `" << a.zone.hostUrl << "`\n";
        if (!a.zone.referrerUrl.empty()) os << "  - ReferrerUrl: `" << a.zone.referrerUrl << "`\n";
    }

    os << "\n## Evidências (" << a.evidences.size() << ")\n\n";
    if (a.evidences.empty()) {
        os << "Nenhuma regra de risco disparou.\n";
    } else {
        os << "| Peso | Regra | Categoria | Indicador | Detalhe |\n";
        os << "|---:|---|---|---|---|\n";
        for (const auto& ev : a.evidences) {
            if (ev.signalClass == SignalClass::AntiFalsePositiveCap) {
                os << "| CAP";
            } else if (ev.weight > 0) {
                os << "| +" << ev.weight;
            } else {
                os << "| " << ev.weight;
            }
            os << " | `" << ev.ruleId << "` | " << ev.category << " | " << ev.title << " | " << ev.detail << " |\n";
        }
    }

    if (a.pe.isPe && !a.pe.sections.empty()) {
        os << "\n## Seções PE (" << a.pe.architectureLabel << ", " << a.pe.subsystemLabel << ")\n\n";
        os << "| Seção | VirtAddr | RawSize | Perm | Entropia | Notas |\n";
        os << "|---|---:|---:|---|---:|---|\n";
        for (const auto& s : a.pe.sections) {
            char row[256]{};
            char perm[4] = { s.isReadable ? 'R' : '-', s.isWritable ? 'W' : '-', s.isExecutable ? 'X' : '-', '\0' };
            std::snprintf(row, sizeof(row), "| `%s` | `0x%08X` | `0x%08X` | `%s` | %.2f | %s |\n",
                          s.name.c_str(), s.virtualAddress, s.rawSize, perm, s.entropy,
                          s.note.empty() ? "-" : s.note.c_str());
            os << row;
        }
    }

    if (a.dotNet.parsed) {
        os << "\n## Metadados .NET\n\n";
        os << "- Runtime: `" << a.dotNet.runtimeVersion << "`\n";
        os << "- Strings de usuário (#US): " << a.dotNet.userStringCount << "\n";
        if (a.dotNet.hasObfuscatorHint) {
            os << "- Ofuscador detectado: " << a.dotNet.obfuscatorName << "\n";
        }
        if (!a.dotNet.suspiciousTypes.empty()) {
            os << "- Referências sensíveis: " << text::joinPreview(a.dotNet.suspiciousTypes, 16) << "\n";
        }
    }

    if (a.archive.isArchive && !a.archive.entries.empty()) {
        os << "\n## Conteúdo do pacote (" << a.archive.format << ")\n\n";
        os << "| Entrada | Tamanho | Criptografado | Score | Nota |\n";
        os << "|---|---:|---|---:|---|\n";
        for (const auto& e : a.archive.entries) {
            os << "| `" << e.name << "` | " << text::formatBytes(e.uncompressedSize)
               << " | " << (e.encrypted ? "Sim" : "Não")
               << " | " << e.riskScore << " | " << (e.note.empty() ? "-" : e.note) << " |\n";
        }
    }

    if (!a.strings.iocs.empty()) {
        os << "\n## IOCs encontrados (" << a.strings.iocs.size() << ")\n\n";
        for (const auto& ioc : a.strings.iocs) {
            os << "- [" << iocCategoryLabel(ioc.category) << "] " << ioc.ruleName
               << " (" << (ioc.isUtf16 ? "UTF-16" : "ASCII") << "): `" << ioc.value << "`\n";
        }
    }

    std::ofstream ofs(std::filesystem::path(text::toWide(outPathUtf8)), std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        if (outError) *outError = "Não foi possível abrir o arquivo de destino.";
        return false;
    }
    ofs << os.str();
    return ofs.good();
}

} // namespace crivo::report
