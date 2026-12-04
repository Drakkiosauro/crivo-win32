// Shared domain types for Crivo's analyzer, scanners, live monitors and UI.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace crivo {

inline constexpr uint32_t kEngineVersion = 200;
inline constexpr const char* kAppVersion = "2.0.0";
inline constexpr size_t kEntropyProfileBins = 128;

enum class Verdict : uint8_t {
    Clean = 0,
    ToolInfo = 1,
    Suspicious = 2,
    ConfirmedThreat = 3,
    Whitelisted = 4,
    Error = 5
};

enum class SignatureStatus : uint8_t {
    NotChecked = 0,
    Unsigned = 1,
    ValidTrustedVendor = 2,
    ValidOther = 3,
    InvalidTampered = 4,
    ExpiredOrUntrustedRoot = 5
};

enum class SignalClass : uint8_t {
    BenignMitigator = 0,
    DualUseCapability = 1,
    PersistenceOrDropper = 2,
    MaliciousIntent = 3,
    AntiFalsePositiveCap = 4
};

enum class Sensitivity : uint8_t {
    Conservative = 0,
    Balanced = 1,
    Aggressive = 2
};

enum class ScanScope : uint8_t {
    Quick = 0,
    CriticalFolders = 1,
    FullSystem = 2,
    CustomFolder = 3,
    SingleFile = 4
};

enum class IocCategory : uint8_t {
    ExfilWebhook = 0,
    BrowserCredentials = 1,
    DiscordToken = 2,
    CryptoWallet = 3,
    SteamSession = 4,
    ScriptObfuscation = 5,
    PersistencePath = 6,
    DefenseEvasion = 7,
    SuspiciousNetwork = 8
};

enum class ApiCategory : uint8_t {
    Normal = 0,
    ProcessInjection = 1,
    DynamicResolution = 2,
    CredentialAccess = 3,
    Surveillance = 4,
    NetworkExfil = 5,
    PersistenceApi = 6,
    EvasionAntiDebug = 7,
    ProcessExecution = 8
};

struct SignatureInfo {
    SignatureStatus status = SignatureStatus::NotChecked;
    bool isCatalogSigned = false;
    std::string signerName;
    std::string issuerName;
    std::string statusDetail;
    uint32_t winVerifyError = 0;
};

struct ZoneInfo {
    bool present = false;
    int zoneId = -1; // 0 Local, 1 Intranet, 2 Trusted, 3 Internet, 4 Restricted
    std::string zoneLabel;
    std::string referrerUrl;
    std::string hostUrl;
    std::string sourceTag; // e.g. "Discord CDN", "Navegador", "Compartilhador"
    bool fromInternet = false;
    bool fromUntrustedHost = false;
};

struct PeSectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t rawAddress = 0;
    uint32_t rawSize = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
    bool isExecutable = false;
    bool isWritable = false;
    bool isReadable = false;
    bool isPackerSection = false;
    bool containsEntryPoint = false;
    std::string note;
};

struct PeImportEntry {
    std::string dllName;
    std::string functionName;
    uint16_t ordinal = 0;
    bool byOrdinal = false;
    ApiCategory category = ApiCategory::Normal;
};

struct PeInfo {
    bool isPe = false;
    bool isValid = false;
    bool is64Bit = false;
    bool isDll = false;
    bool isDriver = false;
    bool isDotNet = false;
    bool hasSecurityDirectory = false;
    bool hasDebugInfo = false;
    bool hasTlsCallbacks = false;
    bool hasAslr = false;
    bool hasDep = false;
    bool hasCfg = false;
    bool hasRwxSection = false;
    bool entryPointOutsideCode = false;
    bool hasPackerSignature = false;
    bool hasOverlay = false;

    uint16_t machine = 0;
    uint16_t subsystem = 0;
    uint32_t timeDateStamp = 0;
    uint32_t entryPointRva = 0;
    uint32_t sizeOfHeaders = 0;
    uint32_t clrDirectoryRva = 0;
    uint32_t clrDirectorySize = 0;
    uint64_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    uint64_t overlayOffset = 0;
    uint64_t overlaySize = 0;
    double overlayEntropy = 0.0;
    double maxSectionEntropy = 0.0;

    std::string architectureLabel;
    std::string subsystemLabel;
    std::string detectedPacker;
    std::string parseError;

    std::vector<PeSectionInfo> sections;
    std::vector<PeImportEntry> imports;
    uint32_t importedDllCount = 0;
};

struct DotNetInfo {
    bool parsed = false;
    std::string runtimeVersion;
    uint32_t userStringCount = 0;
    uint32_t metadataStringCount = 0;
    bool hasObfuscatorHint = false;
    std::string obfuscatorName;
    std::vector<std::string> streamNames;
    std::vector<std::string> suspiciousTypes;
    std::vector<std::string> userStringSamples;
};

struct ArchiveEntryResult {
    std::string name;
    uint64_t compressedSize = 0;
    uint64_t uncompressedSize = 0;
    bool encrypted = false;
    bool doubleExtension = false;
    bool executableLike = false;
    bool inspected = false;
    int riskScore = 0;
    Verdict verdict = Verdict::Clean;
    std::string note;
};

struct ArchiveInfo {
    bool isArchive = false;
    std::string format; // "ZIP" or "MSI"
    uint32_t totalEntries = 0;
    uint32_t inspectedEntries = 0;
    uint32_t encryptedExecutables = 0;
    uint32_t doubleExtensionCount = 0;
    bool zipBombGuarded = false;
    int highestMemberScore = 0;
    std::string highestMemberName;
    std::vector<ArchiveEntryResult> entries;
};

struct IocMatch {
    IocCategory category = IocCategory::SuspiciousNetwork;
    std::string ruleName;
    std::string value;
    bool isUtf16 = false;
};

struct RuleHit {
    std::string id;
    std::string name;
    std::string family;
    std::string description;
    std::string sourceFile;
    int weight = 0;
    SignalClass signalClass = SignalClass::MaliciousIntent;
    std::vector<std::string> matchedTerms;
};

struct StringAnalysis {
    uint32_t totalAsciiStrings = 0;
    uint32_t totalUtf16Strings = 0;
    uint64_t bytesScanned = 0;
    bool truncated = false;
    std::vector<IocMatch> iocs;
};

struct EvidenceItem {
    std::string ruleId;
    std::string category;
    std::string title;
    std::string detail;
    int weight = 0;
    SignalClass signalClass = SignalClass::DualUseCapability;
};

struct AnalysisResult {
    std::string filePath;
    std::string fileName;
    std::string extension;
    uint64_t fileSize = 0;
    uint64_t lastWriteTime = 0;
    std::string sha256;

    double fileEntropy = 0.0;
    bool hasEntropyProfile = false;
    std::array<float, kEntropyProfileBins> entropyProfile{};

    bool isScript = false;
    bool fromCache = false;
    bool deepAnalyzed = false;
    bool antiFpCapped = false;

    int rawScore = 0;
    int riskScore = 0;
    Verdict verdict = Verdict::Clean;
    std::string classification;
    std::string summary;
    std::string errorMessage;

    SignatureInfo signature;
    ZoneInfo zone;
    PeInfo pe;
    DotNetInfo dotNet;
    ArchiveInfo archive;
    StringAnalysis strings;
    std::vector<RuleHit> ruleHits;
    std::vector<EvidenceItem> evidences;

    int64_t analyzedAtUnix = 0;
    double durationMs = 0.0;
};

enum class PersistenceKind : uint8_t {
    RegistryRun = 0,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
    Service,
    Winlogon,
    IfeoDebugger,
    WmiSubscription
};

struct PersistenceItem {
    PersistenceKind kind = PersistenceKind::RegistryRun;
    std::string sourceType;
    std::string location;
    std::string registryRoot;   // "HKCU" or "HKLM"
    std::string registrySubKey;
    bool wow6432 = false;
    std::string name;
    std::string commandLine;
    std::string resolvedPath;
    std::string arguments;
    std::string startupFilePath; // Full path of file or .lnk in Startup
    std::string author;
    bool enabled = true;
    bool canRemediate = false;
    bool targetExists = false;
    bool suspiciousLocation = false;
    bool suspiciousArgs = false;
    int riskScore = 0;
    Verdict verdict = Verdict::Clean;
    SignatureStatus signatureStatus = SignatureStatus::NotChecked;
    std::string signerName;
    std::string reason;
};

struct PersistenceBackup {
    std::string id;
    PersistenceKind kind = PersistenceKind::RegistryRun;
    std::string sourceType;
    std::string location;
    std::string registryRoot;
    std::string registrySubKey;
    bool wow6432 = false;
    std::string name;
    std::string valueData;
    uint32_t valueType = 1; // REG_SZ
    std::string actionTaken; // "removed" or "disabled"
    int64_t createdAtUnix = 0;
};

struct QuarantineEntry {
    std::string id;
    std::string originalPath;
    std::string originalName;
    std::string vaultPath;
    std::string sha256;
    uint64_t fileSize = 0;
    int64_t quarantinedAtUnix = 0;
    int riskScore = 0;
    Verdict verdict = Verdict::Suspicious;
    std::string classification;
    std::string reason;
    std::vector<EvidenceItem> evidences;
};

struct NetEndpoint {
    std::string protocol; // "TCP" or "UDP"
    std::string localAddr;
    uint16_t localPort = 0;
    std::string remoteAddr;
    uint16_t remotePort = 0;
    std::string state;
    bool isExternal = false;
};

struct ProcessInfo {
    uint32_t pid = 0;
    uint32_t parentPid = 0;
    uint32_t threadCount = 0;
    uint64_t workingSetBytes = 0;
    std::string name;
    std::string imagePath;
    std::string commandLine;
    bool elevated = false;
    bool accessDenied = false;
    SignatureStatus signatureStatus = SignatureStatus::NotChecked;
    std::string signerName;
    std::vector<NetEndpoint> connections;
    uint32_t externalConnCount = 0;
    bool suspiciousPath = false;
    bool suspiciousCmd = false;
    std::string note;
};

struct WatchdogEvent {
    int64_t timestampUnix = 0;
    std::string filePath;
    std::string fileName;
    std::string reason;
    int riskScore = 0;
    Verdict verdict = Verdict::Clean;
    bool alertRaised = false;
};

struct OnlineLookupResult {
    bool completed = false;
    bool found = false;
    bool hasError = false;
    std::string provider; // "MalwareBazaar" or "VirusTotal"
    std::string sha256;
    int positives = 0;
    int totalEngines = 0;
    std::string signatureFamily;
    std::string firstSeen;
    std::string fileType;
    std::vector<std::string> tags;
    std::string detail;
    std::string webUrl;
};

struct WhitelistHashEntry {
    std::string sha256;
    std::string label;
    int64_t addedAtUnix = 0;
};

struct WhitelistFolderEntry {
    std::string path;
    int64_t addedAtUnix = 0;
};

struct AppConfig {
    uint32_t maxThreads = 0;
    Sensitivity sensitivity = Sensitivity::Balanced;
    uint32_t maxDeepScanSizeMb = 64;
    bool skipTrustedSignedInBulkScan = true;
    bool useCache = true;
    bool scanAllExtensions = false;
    bool scanArchives = true;

    bool watchdogEnabled = false;
    bool minimizeToTray = true;
    bool trayNotifications = true;

    std::string virusTotalApiKey;
    std::string malwareBazaarApiKey;

    std::vector<WhitelistHashEntry> whitelistedHashes;
    std::vector<WhitelistFolderEntry> whitelistedFolders;

    bool hasLastScan = false;
    int64_t lastScanUnix = 0;
    std::string lastScanScopeLabel;
    uint64_t lastScanFilesTotal = 0;
    uint64_t lastScanCacheHits = 0;
    uint32_t lastScanThreats = 0;
    uint32_t lastScanSuspicious = 0;
    uint32_t lastScanTools = 0;
    double lastScanDurationSec = 0.0;
};

inline const char* verdictLabel(Verdict v) noexcept {
    switch (v) {
        case Verdict::Clean:           return "Limpo";
        case Verdict::ToolInfo:        return "Uso duplo";
        case Verdict::Suspicious:      return "Suspeito";
        case Verdict::ConfirmedThreat: return "Ameaça";
        case Verdict::Whitelisted:     return "Confiável";
        case Verdict::Error:           return "Erro";
    }
    return "Desconhecido";
}

inline const char* verdictLongLabel(Verdict v) noexcept {
    switch (v) {
        case Verdict::Clean:           return "Limpo";
        case Verdict::ToolInfo:        return "Ferramenta / Empacotado";
        case Verdict::Suspicious:      return "Suspeito";
        case Verdict::ConfirmedThreat: return "Ameaça confirmada";
        case Verdict::Whitelisted:     return "Na whitelist";
        case Verdict::Error:           return "Erro de leitura";
    }
    return "Desconhecido";
}

inline const char* signatureLabel(SignatureStatus s) noexcept {
    switch (s) {
        case SignatureStatus::NotChecked:             return "Não checada";
        case SignatureStatus::Unsigned:               return "Sem assinatura";
        case SignatureStatus::ValidTrustedVendor:     return "Válida (editor conhecido)";
        case SignatureStatus::ValidOther:             return "Válida";
        case SignatureStatus::InvalidTampered:        return "Inválida / adulterada";
        case SignatureStatus::ExpiredOrUntrustedRoot: return "Expirada / raiz desconhecida";
    }
    return "Desconhecida";
}

inline const char* iocCategoryLabel(IocCategory c) noexcept {
    switch (c) {
        case IocCategory::ExfilWebhook:       return "Webhook / envio";
        case IocCategory::BrowserCredentials: return "Dados de navegador";
        case IocCategory::DiscordToken:       return "Discord / tokens";
        case IocCategory::CryptoWallet:       return "Carteira cripto";
        case IocCategory::SteamSession:       return "Sessão Steam";
        case IocCategory::ScriptObfuscation:  return "Script / ofuscação";
        case IocCategory::PersistencePath:    return "Persistência";
        case IocCategory::DefenseEvasion:     return "Evasão de defesa";
        case IocCategory::SuspiciousNetwork:  return "Rede / beacon";
    }
    return "Outro";
}

inline const char* apiCategoryLabel(ApiCategory c) noexcept {
    switch (c) {
        case ApiCategory::Normal:            return "Comum";
        case ApiCategory::ProcessInjection:  return "Injeção de processo";
        case ApiCategory::DynamicResolution: return "Memória / carga dinâmica";
        case ApiCategory::CredentialAccess:  return "Credenciais / DPAPI";
        case ApiCategory::Surveillance:      return "Hook / captura";
        case ApiCategory::NetworkExfil:      return "Rede / HTTP";
        case ApiCategory::PersistenceApi:    return "Registro / serviço";
        case ApiCategory::EvasionAntiDebug:  return "Anti-debug";
        case ApiCategory::ProcessExecution:  return "Execução de processo";
    }
    return "Outro";
}

inline const char* sensitivityLabel(Sensitivity s) noexcept {
    switch (s) {
        case Sensitivity::Conservative: return "Conservador";
        case Sensitivity::Balanced:     return "Balanceado";
        case Sensitivity::Aggressive:   return "Agressivo";
    }
    return "Balanceado";
}

} // namespace crivo
