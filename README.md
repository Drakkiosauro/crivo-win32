<div align="center">

<img src="resources/assets/crivo_mark.png" alt="Crivo" width="84" />

# Crivo

**Inspetor de ameaças e analisador estático/heurístico nativo para Windows em C++20.**

<p>
  <img src="https://img.shields.io/badge/C%2B%2B-20-161B22?style=flat-square&logo=cplusplus&logoColor=2F81F7&labelColor=0D0F12" alt="C++20" />
  <img src="https://img.shields.io/badge/Plataforma-Windows%20x64-161B22?style=flat-square&logo=windows&logoColor=8B949E&labelColor=0D0F12" alt="Windows x64" />
  <img src="https://img.shields.io/badge/UI-DirectX%2011%20%2B%20ImGui-161B22?style=flat-square&labelColor=0D0F12" alt="DirectX 11 + Dear ImGui" />
  <img src="https://img.shields.io/badge/Build-CMake%20%2B%20MSVC-161B22?style=flat-square&labelColor=0D0F12" alt="CMake + MSVC" />
  <img src="https://img.shields.io/badge/Testes-31%2F31%20Pass-161B22?style=flat-square&color=2EA043&labelColor=0D0F12" alt="31/31 Testes" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licen%C3%A7a-MIT-161B22?style=flat-square&labelColor=0D0F12" alt="Licença MIT" /></a>
</p>

<p>
  <a href="#por-que-este-projeto-existe">Proposta</a> &middot;
  <a href="#pipeline-de-analise">Arquitetura</a> &middot;
  <a href="#recursos-implementados">Recursos</a> &middot;
  <a href="#assets-embutidos-no-binario">Interface</a> &middot;
  <a href="#compilacao-windows-x64">Compilação</a> &middot;
  <a href="#escopo-e-limitacoes">Limitações</a>
</p>

<br />

<img src="docs/screenshot-overview.png" alt="Tela inicial do Crivo em 125% DPI" width="100%" />

</div>

---

## Por que este projeto existe

Antivírus tradicionais costumam gerar falsos positivos em ferramentas legítimas de engenharia reversa, mods de jogos, loaders ou binários empacotados só porque eles importam APIs como `OpenProcess` ou `VirtualAllocEx` ou têm entropia alta.

O Crivo foi desenhado para **triagem baseada em evidências**: nenhum arquivo é apagado silenciosamente. O motor mostra exatamente qual API, string, seção PE, metadado `.NET`, regra JSON ou origem de download pesou no score, deixando a decisão final com quem opera a máquina.

### Regra anti-falso positivo (Risk Scoring 0-100)

| Faixa | Classificação | Comportamento do motor |
| :--- | :--- | :--- |
| `0 - 19` | **Limpo** | Sem indicadores relevantes ou assinado por fornecedor confiável via `WinVerifyTrust`. |
| `20 - 49` | **Ferramenta / Uso duplo** | Sinais técnicos isolados (injeção de processo, UPX/VMProtect, entropia alta) ficam travados no teto anti-FP (`<= 44`). |
| `50 - 74` | **Suspeito** | Combinação parcial de sinais anômalos que merece inspeção manual no Raio-X. |
| `75 - 100` | **Ameaça Confirmada** | Exige múltiplos pilares combinados (ex.: coleta de credenciais + exfiltração/webhook + persistência ou dropper ofuscado). |

---

## Pipeline de análise

```mermaid
flowchart LR
    A["Arquivo / Pasta / Download"] --> B["Estágio 1: Triagem<br/>SQLite WAL + CNG SHA-256 + WinVerifyTrust"]
    B -->|Cache hit / Limpo| C["Ignorado ou Limpo"]
    B -->|Sinal inicial ou Raio-X| D["Estágio 2: Inspeção Profunda<br/>PE32+ / .NET / Strings / MOTW / JSON / ZIP"]
    D --> E["RiskScorer<br/>Sinergias + Teto Anti-FP <= 44"]
    E --> F["Decisão do Usuário<br/>Raio-X · Quarentena .crv · Whitelist"]
```

---

## Recursos implementados

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Estágio 1: Triagem e performance</h3>
      <ul>
        <li><b>Scanner multi-thread:</b> pool configurável sobre <code>FindFirstFileExW</code>, pulando reparse points, arquivos placeholder de nuvem e o cofre de quarentena.</li>
        <li><b>Cache incremental (SQLite3 WAL):</b> armazena caminho, tamanho, mtime, SHA-256 e veredito para pular arquivos inalterados.</li>
        <li><b>Assinatura digital (<code>WinVerifyTrust</code>):</b> valida Authenticode embutido e catálogos do Windows.</li>
        <li><b>SHA-256 nativo:</b> via Windows CNG (<code>bcrypt.h</code>), sem OpenSSL.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Estágio 2: Raio-X profundo</h3>
      <ul>
        <li><b>Parser PE32 / PE32+:</b> cabeçalhos DOS/NT, seções, entropia de Shannon (global, por seção e mapa de 128 faixas) e IAT / delay-load.</li>
        <li><b>Metadados .NET:</b> leitura de <code>BSJB</code>, streams <code>#Strings</code> e <code>#US</code> (UTF-16LE) e sinais de ofuscação.</li>
        <li><b>Strings e IOCs:</b> ASCII + UTF-16LE (inclusive em offsets ímpares) para webhooks, credenciais de navegadores, Discord, Steam, carteiras e PowerShell ofuscado.</li>
        <li><b>Mark-of-the-Web (NTFS ADS):</b> lê <code>:Zone.Identifier</code> (<code>ZoneId</code>, <code>HostUrl</code>, <code>ReferrerUrl</code>).</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Regras, pacotes e segunda opinião</h3>
      <ul>
        <li><b>Regras JSON (YARA-lite):</b> carrega <code>%LOCALAPPDATA%\Crivo\rules\</code> com texto ASCII/UTF-16LE e hex com wildcard (<code>??</code>), com hot-reload.</li>
        <li><b>Inspeção de <code>.zip</code> e <code>.msi</code>:</b> extração em memória via <code>miniz</code> (com teto contra zip-bomb), detecção de senha em executáveis e extensão dupla (<code>.pdf.exe</code>).</li>
        <li><b>Consulta online opcional:</b> MalwareBazaar e VirusTotal v3 via <code>WinHTTP</code> enviando apenas o SHA-256 quando clicado.</li>
        <li><b>Exportação de laudo:</b> gera relatório completo do Raio-X em <code>.md</code> ou <code>.json</code>.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Monitoramento, persistência e cofre</h3>
      <ul>
        <li><b>Processos e rede:</b> Toolhelp32, linha de comando via PEB, assinatura em cache e sockets TCP/TCP6/UDP por PID.</li>
        <li><b>Watchdog de pastas:</b> <code>ReadDirectoryChangesW</code> assíncrono em Downloads, Desktop, Startup e Temp com alertas na UI e na bandeja.</li>
        <li><b>Persistência em 7 vetores:</b> <code>Run</code>/<code>RunOnce</code> (32/64), Startup, Tarefas, Serviços, <code>Winlogon</code>, <code>IFEO</code> e <code>WMI</code>, com backup JSON e rollback.</li>
        <li><b>Quarentena <code>.crv</code>:</b> XOR rolante com cabeçalho <code>CRIVOQ01</code> e validação de SHA-256 na restauração.</li>
      </ul>
    </td>
  </tr>
</table>

---

## Assets embutidos no binário

A interface roda em janela Win32 borderless com `PerMonitorV2` DPI scaling, bandeja do sistema (`Shell_NotifyIconW`) e menu de contexto `"Analisar com Crivo"` no Explorer via `HKCU` (sem pedir UAC).

Todas as imagens e o ícone multi-resolução são compilados dentro do `Crivo.exe` via `resources/crivo.rc` (`RCDATA`) e decodificados direto para texturas DirectX 11 usando WIC (`TextureLoader`), mantendo o executável autocontido.

<table>
  <tr>
    <td align="center" width="33%">
      <img src="resources/assets/hero_overview.png" alt="Arte do banner principal" height="120" /><br />
      <sub><b>Banner de início</b><br />Blend lateral integrado ao card de status</sub>
    </td>
    <td align="center" width="33%">
      <img src="resources/assets/xray_drop_art.png" alt="Arte da área de arrastar do Raio-X" height="120" /><br />
      <sub><b>Raio-X (Drag &amp; Drop)</b><br />Estado vazio da aba de inspeção profunda</sub>
    </td>
    <td align="center" width="33%">
      <img src="resources/assets/quarantine_vault_art.png" alt="Arte do cofre de quarentena" height="120" /><br />
      <sub><b>Cofre de quarentena</b><br />Estado vazio do cofre <code>.crv</code></sub>
    </td>
  </tr>
</table>

---

## Estrutura do projeto

<details>
<summary>Ver árvore de diretórios completa (66 arquivos em <code>src/</code> e <code>tests/</code>)</summary>

```text
.
├── CMakeLists.txt
├── docs/
│   └── screenshot-overview.png
├── resources/
│   ├── app.manifest
│   ├── crivo.ico
│   ├── crivo.rc
│   ├── resource.h
│   └── assets/               # PNGs embutidos via RCDATA e carregados por WIC -> DX11
├── src/
│   ├── main.cpp
│   ├── core/                 # Text, WinPath, Crypto (CNG), ZoneInfo, TrustVerifier, ConfigStore, ReportExporter
│   ├── engine/               # PeParser, DotNetInspector, StringExtractor, RuleSet, ArchiveScanner, RiskScorer, FileAnalyzer
│   ├── scanner/              # ThreadPool, ScanCache (SQLite3), FileScanner, PersistenceScanner
│   ├── quarantine/           # QuarantineManager (.crv + metadados JSON)
│   ├── monitor/              # ProcessMonitor (Toolhelp32/PEB/TCP/UDP), FolderWatchdog
│   ├── net/                  # HashLookup (WinHTTP: MalwareBazaar / VirusTotal)
│   └── ui/                   # WindowApp (Win32/DX11), TextureLoader, ShellIntegration, Theme, AppController e Views
└── tests/
    └── engine_tests.cpp      # 31 testes automatizados (incluindo auto-scan do Crivo.exe)
```

</details>

---

## Compilação (Windows x64)

### Pré-requisitos
- Windows 10 ou 11 (x64)
- Visual Studio 2022 ou superior com workload **Desktop development with C++** (MSVC com C++20, Windows SDK, CMake e Ninja)

As dependências (`Dear ImGui v1.91.8`, `nlohmann/json v3.11.3`, `SQLite 3.49.1` e `miniz 3.0.2`) são baixadas automaticamente pelo CMake via `FetchContent` na primeira configuração.

### Build e testes

No **Developer PowerShell** ou **x64 Native Tools Command Prompt**:

```powershell
git clone https://github.com/Drakkiosauro/crivo-win32.git
cd crivo-win32
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Executar a suíte de 31 testes (inclui o auto-scan do próprio `Crivo.exe` para verificar zero falsos positivos):

```powershell
.\build\crivo_tests.exe .\build\Crivo.exe
```

Abrir a interface ou inspecionar um arquivo direto no Raio-X:

```powershell
.\build\Crivo.exe
.\build\Crivo.exe "C:\caminho\para\arquivo.exe"
```

---

## Escopo e limitações

O Crivo roda inteiramente em **user-mode**. Ele não instala driver de kernel (minifilter), não faz bloqueio preventivo de execução no nível do sistema operacional e não substitui um EDR corporativo ou o Windows Defender. O objetivo do projeto é servir como ferramenta de inspeção técnica, triagem de arquivos suspeitos e demonstração prática de Windows Internals e UI nativa em C++20.

## Licença

Distribuído sob a licença MIT. Veja [LICENSE](LICENSE) para mais detalhes.
