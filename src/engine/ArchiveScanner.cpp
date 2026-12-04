// Inspects ZIP archives via miniz with strict expansion caps to guard against zip bombs.
#include "engine/ArchiveScanner.hpp"
#include "core/Crypto.hpp"
#include "core/Text.hpp"
#include "core/WinPath.hpp"
#include "engine/DotNetInspector.hpp"
#include "engine/PeParser.hpp"
#include "engine/RiskScorer.hpp"
#include "engine/StringExtractor.hpp"

#include <miniz.h>

#include <algorithm>
#include <vector>

namespace crivo::engine {

namespace {

constexpr uint32_t kMaxListedEntries = 200;
constexpr uint32_t kMaxInspectedMembers = 48;
constexpr uint64_t kMaxMemberBytes = 16u * 1024u * 1024u;
constexpr uint64_t kMaxTotalExtractedBytes = 48u * 1024u * 1024u;
constexpr uint64_t kMaxExpansionRatio = 120;

} // namespace

bool hasZipMagic(const uint8_t* data, size_t size) noexcept {
    return data && size >= 4 && data[0] == 0x50 && data[1] == 0x4B &&
           ((data[2] == 0x03 && data[3] == 0x04) || (data[2] == 0x05 && data[3] == 0x06));
}

bool hasOleMsiMagic(const uint8_t* data, size_t size) noexcept {
    static constexpr uint8_t kOle[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    if (!data || size < 8) return false;
    for (int i = 0; i < 8; ++i) {
        if (data[i] != kOle[i]) return false;
    }
    return true;
}

ArchiveInfo inspectArchiveBuffer(
    const uint8_t* data,
    size_t size,
    const std::string& extensionLower,
    const RuleSet* rules,
    Sensitivity sensitivity) {
    ArchiveInfo info;
    if (!data || size < 8) return info;

    if (extensionLower == ".msi" && hasOleMsiMagic(data, size)) {
        info.isArchive = true;
        info.format = "MSI (OLE2)";
        return info;
    }

    if (!hasZipMagic(data, size)) return info;

    mz_zip_archive zip{};
    if (!mz_zip_reader_init_mem(&zip, data, size, 0)) {
        return info;
    }

    info.isArchive = true;
    info.format = "ZIP";
    info.totalEntries = mz_zip_reader_get_num_files(&zip);

    uint64_t totalExtracted = 0;
    const uint32_t loopMax = std::min<uint32_t>(info.totalEntries, kMaxListedEntries);

    for (uint32_t i = 0; i < loopMax; ++i) {
        mz_zip_archive_file_stat st{};
        if (!mz_zip_reader_file_stat(&zip, i, &st)) continue;
        if (mz_zip_reader_is_file_a_directory(&zip, i)) continue;

        ArchiveEntryResult er;
        er.name = st.m_filename;
        er.compressedSize = st.m_comp_size;
        er.uncompressedSize = st.m_uncomp_size;
        er.encrypted = mz_zip_reader_is_file_encrypted(&zip, i) != 0;

        const std::string ext = winpath::extensionLower(er.name);
        er.doubleExtension = winpath::hasDoubleExecutableExtension(er.name);
        er.executableLike = winpath::isPeExtension(ext) || winpath::isScriptExtension(ext) ||
                            ext == ".lnk" || ext == ".pif" || ext == ".iso" || ext == ".msi";

        if (er.doubleExtension) {
            ++info.doubleExtensionCount;
            er.note = "Extensão dupla suspeita";
            er.riskScore = std::max(er.riskScore, 45);
        }

        if (er.encrypted && er.executableLike) {
            ++info.encryptedExecutables;
            er.note = er.note.empty() ? "Executável/script protegido por senha" : (er.note + " | protegido por senha");
            er.riskScore = std::max(er.riskScore, 35);
            info.entries.push_back(std::move(er));
            continue;
        }

        const bool ratioExceeded = st.m_comp_size > 0 &&
            (st.m_uncomp_size / st.m_comp_size) > kMaxExpansionRatio &&
            st.m_uncomp_size > (2u * 1024u * 1024u);
        if (ratioExceeded) {
            info.zipBombGuarded = true;
            er.note = "Taxa de compressão anômala (proteção zip-bomb)";
            info.entries.push_back(std::move(er));
            continue;
        }

        const bool worthExtracting = er.executableLike &&
                                     !er.encrypted &&
                                     st.m_uncomp_size > 0 &&
                                     st.m_uncomp_size <= kMaxMemberBytes &&
                                     info.inspectedEntries < kMaxInspectedMembers &&
                                     (totalExtracted + st.m_uncomp_size) <= kMaxTotalExtractedBytes;

        if (worthExtracting) {
            std::vector<uint8_t> member(static_cast<size_t>(st.m_uncomp_size));
            if (mz_zip_reader_extract_to_mem(&zip, i, member.data(), member.size(), 0)) {
                totalExtracted += member.size();
                ++info.inspectedEntries;
                er.inspected = true;

                AnalysisResult sub;
                sub.filePath = er.name;
                sub.fileName = winpath::fileName(er.name);
                sub.extension = ext;
                sub.fileSize = member.size();
                sub.isScript = winpath::isScriptExtension(ext);
                sub.deepAnalyzed = true;
                sub.signature.status = SignatureStatus::NotChecked;
                sub.fileEntropy = crypto::shannonEntropy(member.data(), member.size());

                std::vector<std::string> clrStrings;
                if (hasPeMagic(member.data(), member.size())) {
                    sub.pe = parsePe(member.data(), member.size(), member.size());
                    if (sub.pe.isDotNet) {
                        sub.dotNet = inspectDotNetMetadata(member.data(), member.size(), sub.pe, clrStrings);
                    }
                }
                sub.strings = extractStringsAndIocs(member.data(), member.size(), sub.isScript, false,
                                                    clrStrings.empty() ? nullptr : &clrStrings);
                if (rules) {
                    sub.ruleHits = rules->match(member.data(), member.size(), ext);
                }
                evaluateRisk(sub, sensitivity);

                er.riskScore = std::max(er.riskScore, sub.riskScore);
                er.verdict = sub.verdict;
                if (!sub.classification.empty() && sub.riskScore >= 20) {
                    er.note = er.note.empty() ? sub.classification : (er.note + " | " + sub.classification);
                }
                if (er.riskScore > info.highestMemberScore) {
                    info.highestMemberScore = er.riskScore;
                    info.highestMemberName = er.name;
                }
            }
        }

        if (er.executableLike || er.encrypted || er.doubleExtension || info.entries.size() < 40) {
            info.entries.push_back(std::move(er));
        }
    }

    mz_zip_reader_end(&zip);

    std::stable_sort(info.entries.begin(), info.entries.end(), [](const ArchiveEntryResult& a, const ArchiveEntryResult& b) {
        if (a.riskScore != b.riskScore) return a.riskScore > b.riskScore;
        if (a.executableLike != b.executableLike) return a.executableLike > b.executableLike;
        return a.name < b.name;
    });
    return info;
}

} // namespace crivo::engine
