// Single-pass file reader wired to Authenticode, Zone.Identifier, PE, .NET, ZIP, IOCs and RuleSet.
#include "engine/FileAnalyzer.hpp"

#include "core/Crypto.hpp"
#include "core/Text.hpp"
#include "core/TrustVerifier.hpp"
#include "core/WinPath.hpp"
#include "core/ZoneInfo.hpp"
#include "engine/ArchiveScanner.hpp"
#include "engine/DotNetInspector.hpp"
#include "engine/PeParser.hpp"
#include "engine/RiskScorer.hpp"
#include "engine/StringExtractor.hpp"

#include <algorithm>
#include <chrono>
#include <vector>

namespace crivo::engine {

FileAnalyzer::FileAnalyzer(ConfigStore& config, const RuleSet* rules)
    : config_(config), rules_(rules) {}

AnalysisResult FileAnalyzer::analyzeDeep(const std::string& filePathUtf8) const {
    const AppConfig snap = config_.snapshot();
    AnalyzeOptions opts;
    opts.forceDeep = true;
    opts.skipTrustedSigned = false;
    opts.verifySignature = true;
    opts.scanArchives = true;
    opts.computeEntropyProfile = true;
    opts.maxDeepScanBytes = static_cast<size_t>(snap.maxDeepScanSizeMb) * 1024u * 1024u;
    opts.sensitivity = snap.sensitivity;
    return analyzeFile(filePathUtf8, opts);
}

AnalysisResult FileAnalyzer::analyzeFile(const std::string& filePathUtf8, const AnalyzeOptions& opts) const {
    const auto t0 = std::chrono::steady_clock::now();

    AnalysisResult res;
    res.filePath = filePathUtf8;
    res.fileName = winpath::fileName(filePathUtf8);
    res.extension = winpath::extensionLower(filePathUtf8);
    res.isScript = winpath::isScriptExtension(res.extension);
    res.analyzedAtUnix = text::nowUnixSeconds();

    auto stampTime = [&] {
        res.durationMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    };

    const crypto::FileMeta meta = crypto::readFileMeta(filePathUtf8);
    if (!meta.exists) {
        res.verdict = Verdict::Error;
        res.classification = "Sem acesso";
        res.errorMessage = meta.error;
        res.summary = "Não deu para abrir o arquivo: " + meta.error;
        stampTime();
        return res;
    }

    res.fileSize = meta.fileSize;
    res.lastWriteTime = meta.lastWriteTime;

    const bool folderTrusted = !opts.ignoreWhitelist && config_.isPathWhitelisted(filePathUtf8);
    if (folderTrusted && !opts.forceDeep) {
        res.verdict = Verdict::Whitelisted;
        res.classification = "Whitelist (pasta)";
        res.summary = "Dentro de uma pasta marcada como confiável.";
        stampTime();
        return res;
    }

    if (res.fileSize == 0) {
        res.sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        res.verdict = folderTrusted ? Verdict::Whitelisted : Verdict::Clean;
        res.classification = "Arquivo vazio";
        res.summary = "0 bytes.";
        stampTime();
        return res;
    }

    res.zone = zone::readZoneIdentifier(filePathUtf8);

    const bool extPe = winpath::isPeExtension(res.extension);
    const bool extArch = winpath::isArchiveExtension(res.extension);
    const bool readFull = opts.forceDeep || extPe || res.isScript ||
                          (opts.scanArchives && extArch) ||
                          winpath::isPriorityScanExtension(res.extension) ||
                          res.fileSize <= (4u * 1024u * 1024u);

    std::vector<uint8_t> buf;
    uint64_t totalSize = res.fileSize;
    bool truncated = false;
    std::string ioErr;
    const size_t cap = std::max<size_t>(opts.maxDeepScanBytes, 1024u * 1024u);

    if (readFull) {
        if (!crypto::readFileUpTo(filePathUtf8, cap, buf, &totalSize, &truncated, &ioErr)) {
            res.verdict = Verdict::Error;
            res.classification = "Bloqueado";
            res.errorMessage = ioErr;
            res.summary = "Falha de leitura: " + ioErr;
            stampTime();
            return res;
        }
        res.fileSize = totalSize;
        if (!truncated) {
            crypto::sha256Buffer(buf.data(), buf.size(), res.sha256);
        } else if (!crypto::sha256File(filePathUtf8, res.sha256, &ioErr)) {
            res.errorMessage = ioErr;
        }
    } else {
        std::vector<uint8_t> head;
        if (!crypto::readFileUpTo(filePathUtf8, 4096, head, &totalSize, &truncated, &ioErr)) {
            res.verdict = Verdict::Error;
            res.classification = "Bloqueado";
            res.errorMessage = ioErr;
            res.summary = "Falha de leitura: " + ioErr;
            stampTime();
            return res;
        }
        if (hasPeMagic(head.data(), head.size())) {
            crypto::readFileUpTo(filePathUtf8, cap, buf, &totalSize, &truncated, &ioErr);
        }
        crypto::sha256File(filePathUtf8, res.sha256, &ioErr);
    }

    const bool hashTrusted = !opts.ignoreWhitelist && !res.sha256.empty() && config_.isHashWhitelisted(res.sha256);
    if ((hashTrusted || folderTrusted) && !opts.forceDeep) {
        res.verdict = Verdict::Whitelisted;
        res.classification = hashTrusted ? "Whitelist (SHA-256)" : "Whitelist (pasta)";
        res.summary = "Marcado como confiável.";
        stampTime();
        return res;
    }

    const bool isPe = !buf.empty() && hasPeMagic(buf.data(), buf.size());
    const bool isZip = !buf.empty() && opts.scanArchives && (res.extension == ".zip" || opts.forceDeep) && hasZipMagic(buf.data(), buf.size());
    const bool isMsi = !buf.empty() && opts.scanArchives && res.extension == ".msi" && hasOleMsiMagic(buf.data(), buf.size());

    if (opts.verifySignature && (isPe || extPe || isMsi || (opts.forceDeep && res.isScript))) {
        res.signature = trust::verifyAuthenticode(filePathUtf8);
        if (!opts.forceDeep && opts.skipTrustedSigned &&
            res.signature.status == SignatureStatus::ValidTrustedVendor) {
            res.verdict = Verdict::Clean;
            res.classification = "Oficial verificado";
            res.summary = "Assinado por " + res.signature.signerName + ".";
            res.evidences.push_back({
                "SIG-TRUSTED", "Assinatura", "Assinado por editor conhecido",
                res.signature.signerName + (res.signature.isCatalogSigned ? " (catálogo Windows)" : " (embutida)"),
                -45, SignalClass::BenignMitigator
            });
            stampTime();
            return res;
        }
    }

    if (!buf.empty() && (opts.forceDeep || isPe || isZip || isMsi || res.isScript || winpath::isPriorityScanExtension(res.extension))) {
        res.deepAnalyzed = true;
        res.fileEntropy = crypto::shannonEntropy(buf.data(), buf.size());
        if (opts.computeEntropyProfile) {
            res.entropyProfile = crypto::entropyProfile(buf.data(), buf.size());
            res.hasEntropyProfile = true;
        }

        std::vector<std::string> clrStrings;
        if (isPe) {
            res.pe = parsePe(buf.data(), buf.size(), res.fileSize);
            if (res.pe.isDotNet) {
                res.dotNet = inspectDotNetMetadata(buf.data(), buf.size(), res.pe, clrStrings);
            }
        } else if ((isZip || isMsi) && !truncated) {
            res.archive = inspectArchiveBuffer(buf.data(), buf.size(), res.extension, rules_, opts.sensitivity);
        }

        // Skip noisy raw string scans across compressed ZIP streams; members are already inspected unpacked.
        if (!isZip) {
            res.strings = extractStringsAndIocs(
                buf.data(), buf.size(), res.isScript, truncated,
                clrStrings.empty() ? nullptr : &clrStrings);
            if (rules_) {
                res.ruleHits = rules_->match(buf.data(), buf.size(), res.extension);
            }
        }
        evaluateRisk(res, opts.sensitivity);
    } else {
        res.verdict = Verdict::Clean;
        res.classification = "Dados";
        res.summary = "Sem cabeçalho executável.";
    }

    if (hashTrusted || folderTrusted) {
        res.evidences.push_back({
            "WL-MATCH", "Whitelist",
            hashTrusted ? "SHA-256 na whitelist" : "Pasta na whitelist",
            "Análise exibida no Raio-X; ignorado nas varreduras.",
            0, SignalClass::BenignMitigator
        });
        res.verdict = Verdict::Whitelisted;
    }

    stampTime();
    return res;
}

} // namespace crivo::engine
