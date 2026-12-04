// Validates embedded and catalog-signed Windows binaries without blocking on network CRL lookups.
#include "core/TrustVerifier.hpp"
#include "core/Text.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <array>
#include <cstdio>
#include <vector>

namespace crivo::trust {

namespace {

std::string certDisplayName(PCCERT_CONTEXT cert, DWORD flags) {
    if (!cert) return {};
    const DWORD chars = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, nullptr, nullptr, 0);
    if (chars <= 1) return {};
    std::wstring buf(chars, L'\0');
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, nullptr, buf.data(), chars);
    if (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return text::toUtf8(buf);
}

void readSignerMetadata(const std::wstring& path, std::string& outSigner, std::string& outIssuer) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    DWORD encoding = 0, contentType = 0, formatType = 0;

    const BOOL queried = CryptQueryObject(
        CERT_QUERY_OBJECT_FILE,
        path.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
        CERT_QUERY_FORMAT_FLAG_BINARY,
        0,
        &encoding,
        &contentType,
        &formatType,
        &store,
        &msg,
        nullptr);
    if (!queried || !store || !msg) {
        if (store) CertCloseStore(store, 0);
        if (msg) CryptMsgClose(msg);
        return;
    }

    DWORD infoSize = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &infoSize) && infoSize > 0) {
        std::vector<uint8_t> raw(infoSize);
        if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, raw.data(), &infoSize)) {
            const auto* signer = reinterpret_cast<const CMSG_SIGNER_INFO*>(raw.data());
            CERT_INFO query{};
            query.Issuer = signer->Issuer;
            query.SerialNumber = signer->SerialNumber;

            PCCERT_CONTEXT cert = CertFindCertificateInStore(
                store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &query, nullptr);
            if (cert) {
                outSigner = certDisplayName(cert, 0);
                outIssuer = certDisplayName(cert, CERT_NAME_ISSUER_FLAG);
                CertFreeCertificateContext(cert);
            }
        }
    }

    CertCloseStore(store, 0);
    CryptMsgClose(msg);
}

LONG invokeVerifyTrust(WINTRUST_DATA& wtd) {
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &wtd);
    return status;
}

bool verifyViaCatalog(const std::wstring& filePath, const wchar_t* hashAlg, SignatureInfo& out) {
    HANDLE file = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    HCATADMIN catAdmin = nullptr;
    if (!CryptCATAdminAcquireContext2(&catAdmin, nullptr, hashAlg, nullptr, 0)) {
        CloseHandle(file);
        return false;
    }

    DWORD hashSize = 0;
    CryptCATAdminCalcHashFromFileHandle2(catAdmin, file, &hashSize, nullptr, 0);
    std::vector<BYTE> digest(hashSize);
    HCATINFO catInfo = nullptr;
    if (hashSize > 0 && CryptCATAdminCalcHashFromFileHandle2(catAdmin, file, &hashSize, digest.data(), 0)) {
        catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, digest.data(), hashSize, 0, nullptr);
    }

    bool matched = false;
    CATALOG_INFO ci{};
    ci.cbStruct = sizeof(CATALOG_INFO);
    if (catInfo && CryptCATCatalogInfoFromContext(catInfo, &ci, 0)) {
        const std::wstring memberTag = text::toWide(text::toHexLower(digest.data(), digest.size()));
        WINTRUST_CATALOG_INFO wtci{};
        wtci.cbStruct = sizeof(WINTRUST_CATALOG_INFO);
        wtci.pcwszCatalogFilePath = ci.wszCatalogFile;
        wtci.pcwszMemberFilePath = filePath.c_str();
        wtci.pcwszMemberTag = memberTag.c_str();
        wtci.hMemberFile = file;
        wtci.pbCalculatedFileHash = digest.data();
        wtci.cbCalculatedFileHash = hashSize;

        WINTRUST_DATA wtd{};
        wtd.cbStruct = sizeof(WINTRUST_DATA);
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.pCatalog = &wtci;
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

        const LONG status = invokeVerifyTrust(wtd);
        out.winVerifyError = static_cast<uint32_t>(status);
        out.isCatalogSigned = true;
        readSignerMetadata(ci.wszCatalogFile, out.signerName, out.issuerName);

        if (status == ERROR_SUCCESS) {
            out.status = isTrustedPublisher(out.signerName) ? SignatureStatus::ValidTrustedVendor : SignatureStatus::ValidOther;
            out.statusDetail = "Válida via catálogo do Windows";
            matched = true;
        } else if (status == CERT_E_EXPIRED || status == CERT_E_UNTRUSTEDROOT || status == TRUST_E_EXPLICIT_DISTRUST) {
            out.status = SignatureStatus::ExpiredOrUntrustedRoot;
            out.statusDetail = "Catálogo expirado ou raiz não confiável";
            matched = true;
        } else if (status == TRUST_E_BAD_DIGEST) {
            out.status = SignatureStatus::InvalidTampered;
            out.statusDetail = "Hash diferente do catálogo";
            matched = true;
        }
    }

    if (catInfo) CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
    CryptCATAdminReleaseContext(catAdmin, 0);
    CloseHandle(file);
    return matched;
}

} // namespace

bool isTrustedPublisher(const std::string& signerName) {
    if (signerName.empty()) return false;
    const std::string lower = text::toLowerAscii(signerName);
    static constexpr std::array<const char*, 34> kPublishers = {
        "microsoft", "windows", "nvidia corporation", "advanced micro devices",
        "intel corporation", "valve corp", "google llc", "google inc",
        "mozilla corporation", "discord inc", "github, inc", "jetbrains",
        "adobe inc", "adobe systems", "realtek semiconductor", "logitech",
        "razer usa", "corsair memory", "epic games", "riot games",
        "electronic arts", "oracle corporation", "python software foundation",
        "spotify ab", "slack technologies", "zoom video", "cloudflare, inc",
        "apple inc", "dropbox, inc", "vmware", "bitdefender",
        "malwarebytes", "dell inc", "lenovo"
    };
    for (const char* pub : kPublishers) {
        if (lower.find(pub) != std::string::npos) return true;
    }
    return false;
}

SignatureInfo verifyAuthenticode(const std::string& filePathUtf8) {
    SignatureInfo info;
    const std::wstring wPath = text::toWide(filePathUtf8);
    if (wPath.empty()) {
        info.status = SignatureStatus::Unsigned;
        info.statusDetail = "Caminho inválido";
        return info;
    }

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileInfo.pcwszFilePath = wPath.c_str();

    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(WINTRUST_DATA);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    const LONG status = invokeVerifyTrust(wtd);
    info.winVerifyError = static_cast<uint32_t>(status);

    if (status == ERROR_SUCCESS) {
        readSignerMetadata(wPath, info.signerName, info.issuerName);
        info.status = isTrustedPublisher(info.signerName) ? SignatureStatus::ValidTrustedVendor : SignatureStatus::ValidOther;
        info.statusDetail = "Assinatura embutida válida";
        return info;
    }

    if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN || status == TRUST_E_PROVIDER_UNKNOWN) {
        // Core Windows system binaries are typically catalog-signed rather than embedded-signed.
        if (verifyViaCatalog(wPath, BCRYPT_SHA256_ALGORITHM, info)) return info;
        if (verifyViaCatalog(wPath, BCRYPT_SHA1_ALGORITHM, info)) return info;
        info.status = SignatureStatus::Unsigned;
        info.statusDetail = "Sem assinatura embutida nem em catálogo";
        return info;
    }

    readSignerMetadata(wPath, info.signerName, info.issuerName);

    if (status == TRUST_E_BAD_DIGEST || status == CRYPT_E_HASH_VALUE) {
        info.status = SignatureStatus::InvalidTampered;
        info.statusDetail = "Arquivo alterado depois de assinado";
        return info;
    }

    char codeBuf[96]{};
    if (status == CERT_E_EXPIRED || status == CERT_E_UNTRUSTEDROOT || status == CERT_E_CHAINING ||
        status == TRUST_E_EXPLICIT_DISTRUST || status == TRUST_E_SUBJECT_NOT_TRUSTED ||
        status == CRYPT_E_SECURITY_SETTINGS) {
        info.status = SignatureStatus::ExpiredOrUntrustedRoot;
        std::snprintf(codeBuf, sizeof(codeBuf), "Certificado expirado ou cadeia não confiável (0x%08lX)",
                      static_cast<unsigned long>(status));
    } else {
        info.status = SignatureStatus::InvalidTampered;
        std::snprintf(codeBuf, sizeof(codeBuf), "Falha na checagem Authenticode (0x%08lX)",
                      static_cast<unsigned long>(status));
    }
    info.statusDetail = codeBuf;
    return info;
}

} // namespace crivo::trust
