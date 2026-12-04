// Native HTTPS client sending only 64-char SHA-256 digests with strict timeouts.
#include "net/HashLookup.hpp"
#include "core/Text.hpp"

#include <windows.h>
#include <winhttp.h>
#include <nlohmann/json.hpp>

#include <cstdio>
#include <vector>

namespace crivo::net {

using nlohmann::json;

namespace {

struct HttpResponse {
    bool ok = false;
    DWORD statusCode = 0;
    std::string body;
    std::string error;
};

HttpResponse httpsRequest(
    const wchar_t* host,
    const wchar_t* verb,
    const std::wstring& path,
    const std::wstring& extraHeaders,
    const std::string& postBody) {
    HttpResponse resp;
    HINTERNET session = WinHttpOpen(L"Crivo/2.0 (SHA256-Lookup)", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        resp.error = "Falha ao abrir sessão WinHTTP.";
        return resp;
    }
    WinHttpSetTimeouts(session, 5000, 6000, 6000, 8000);

    HINTERNET conn = WinHttpConnect(session, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!conn) {
        WinHttpCloseHandle(session);
        resp.error = "Falha ao conectar no servidor remoto.";
        return resp;
    }

    HINTERNET req = WinHttpOpenRequest(conn, verb, path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!req) {
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        resp.error = "Falha ao criar requisição HTTPS.";
        return resp;
    }

    if (!extraHeaders.empty()) {
        WinHttpAddRequestHeaders(req, extraHeaders.c_str(), static_cast<DWORD>(extraHeaders.size()), WINHTTP_ADDREQ_FLAG_ADD);
    }

    LPVOID bodyPtr = postBody.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(postBody.data());
    const DWORD bodyLen = static_cast<DWORD>(postBody.size());
    if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, bodyPtr, bodyLen, bodyLen, 0) ||
        !WinHttpReceiveResponse(req, nullptr)) {
        char buf[96]{};
        std::snprintf(buf, sizeof(buf), "Sem resposta HTTPS (erro %lu).", GetLastError());
        resp.error = buf;
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return resp;
    }

    DWORD statusSize = sizeof(resp.statusCode);
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &resp.statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);

    constexpr size_t kMaxRespBytes = 512 * 1024;
    DWORD avail = 0;
    while (WinHttpQueryDataAvailable(req, &avail) && avail > 0 && resp.body.size() < kMaxRespBytes) {
        const DWORD toRead = (avail > 16384) ? 16384 : avail;
        std::vector<char> chunk(toRead);
        DWORD got = 0;
        if (!WinHttpReadData(req, chunk.data(), toRead, &got) || got == 0) break;
        resp.body.append(chunk.data(), got);
    }

    resp.ok = true;
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    return resp;
}

} // namespace

OnlineLookupResult queryMalwareBazaar(const std::string& sha256, const std::string& optionalAuthKey) {
    OnlineLookupResult out;
    out.provider = "MalwareBazaar";
    out.sha256 = text::toLowerAscii(text::trim(sha256));
    out.webUrl = "https://bazaar.abuse.ch/sample/" + out.sha256 + "/";
    out.completed = true;

    if (!text::isValidSha256Hex(out.sha256)) {
        out.hasError = true;
        out.detail = "SHA-256 inválido.";
        return out;
    }

    std::wstring headers = L"Content-Type: application/x-www-form-urlencoded\r\n";
    if (!optionalAuthKey.empty()) {
        headers += L"Auth-Key: " + text::toWide(text::trim(optionalAuthKey)) + L"\r\n";
    }

    const HttpResponse r = httpsRequest(
        L"mb-api.abuse.ch", L"POST", L"/api/v1/", headers, "query=get_info&hash=" + out.sha256);
    if (!r.ok) {
        out.hasError = true;
        out.detail = r.error;
        return out;
    }
    if (r.statusCode == 401 || r.statusCode == 403) {
        out.hasError = true;
        out.detail = "API pediu Auth-Key do MalwareBazaar (configure em Config > Online).";
        return out;
    }

    try {
        const json j = json::parse(r.body);
        const std::string qStatus = j.value("query_status", "");
        if (qStatus == "hash_not_found") {
            out.found = false;
            out.detail = "Hash não catalogado no MalwareBazaar.";
            return out;
        }
        if (qStatus == "ok" && j.contains("data") && j["data"].is_array() && !j["data"].empty()) {
            const auto& sample = j["data"][0];
            out.found = true;
            out.positives = 1;
            out.totalEngines = 1;
            out.signatureFamily = sample.contains("signature") && sample["signature"].is_string()
                ? sample["signature"].get<std::string>() : "Catalogado";
            out.firstSeen = sample.value("first_seen", "");
            out.fileType = sample.value("file_type", "");
            if (sample.contains("tags") && sample["tags"].is_array()) {
                for (const auto& t : sample["tags"]) {
                    if (t.is_string() && out.tags.size() < 8) out.tags.push_back(t.get<std::string>());
                }
            }
            out.detail = "Amostra conhecida no MalwareBazaar (" + out.signatureFamily + ").";
            return out;
        }
        out.hasError = true;
        out.detail = "Resposta inesperada (" + (qStatus.empty() ? std::to_string(r.statusCode) : qStatus) + ").";
    } catch (const json::exception&) {
        out.hasError = true;
        out.detail = "Não foi possível interpretar JSON do MalwareBazaar (HTTP " + std::to_string(r.statusCode) + ").";
    }
    return out;
}

OnlineLookupResult queryVirusTotal(const std::string& sha256, const std::string& apiKey) {
    OnlineLookupResult out;
    out.provider = "VirusTotal";
    out.sha256 = text::toLowerAscii(text::trim(sha256));
    out.webUrl = "https://www.virustotal.com/gui/file/" + out.sha256;
    out.completed = true;

    const std::string key = text::trim(apiKey);
    if (key.empty()) {
        out.hasError = true;
        out.detail = "Configure sua API key gratuita do VirusTotal em Config > Online.";
        return out;
    }
    if (!text::isValidSha256Hex(out.sha256)) {
        out.hasError = true;
        out.detail = "SHA-256 inválido.";
        return out;
    }

    const std::wstring headers = L"x-apikey: " + text::toWide(key) + L"\r\nAccept: application/json\r\n";
    const HttpResponse r = httpsRequest(
        L"www.virustotal.com", L"GET", L"/api/v3/files/" + text::toWide(out.sha256), headers, "");
    if (!r.ok) {
        out.hasError = true;
        out.detail = r.error;
        return out;
    }
    if (r.statusCode == 404) {
        out.found = false;
        out.detail = "Hash ainda não existe no VirusTotal.";
        return out;
    }
    if (r.statusCode == 401) {
        out.hasError = true;
        out.detail = "API key do VirusTotal recusada (401).";
        return out;
    }
    if (r.statusCode == 429) {
        out.hasError = true;
        out.detail = "Limite de requisições da API do VirusTotal atingido (429).";
        return out;
    }
    if (r.statusCode != 200) {
        out.hasError = true;
        out.detail = "VirusTotal respondeu HTTP " + std::to_string(r.statusCode) + ".";
        return out;
    }

    try {
        const json j = json::parse(r.body);
        const auto& attrs = j.at("data").at("attributes");
        const auto& stats = attrs.at("last_analysis_stats");
        const int mal = stats.value("malicious", 0);
        const int susp = stats.value("suspicious", 0);
        const int harmless = stats.value("harmless", 0);
        const int undet = stats.value("undetected", 0);
        out.found = true;
        out.positives = mal + susp;
        out.totalEngines = mal + susp + harmless + undet;
        if (attrs.contains("popular_threat_classification") && attrs["popular_threat_classification"].is_object()) {
            out.signatureFamily = attrs["popular_threat_classification"].value("suggested_threat_label", "");
        }
        out.fileType = attrs.value("type_description", "");
        if (attrs.contains("first_submission_date") && attrs["first_submission_date"].is_number_integer()) {
            out.firstSeen = text::formatUnixTime(attrs["first_submission_date"].get<int64_t>());
        }
        if (attrs.contains("tags") && attrs["tags"].is_array()) {
            for (const auto& t : attrs["tags"]) {
                if (t.is_string() && out.tags.size() < 8) out.tags.push_back(t.get<std::string>());
            }
        }
        char buf[96]{};
        std::snprintf(buf, sizeof(buf), "%d/%d motores sinalizaram%s%s.",
                      out.positives, out.totalEngines,
                      out.signatureFamily.empty() ? "" : " - ",
                      out.signatureFamily.c_str());
        out.detail = buf;
    } catch (const json::exception&) {
        out.hasError = true;
        out.detail = "Falha ao ler resposta JSON do VirusTotal.";
    }
    return out;
}

} // namespace crivo::net
