# Implementation Specification: `MCPDR` (`mcpdr`) — MCP Detection & Response

> [!NOTE]
> **Project Name:** `MCPDR` (CLI & Python package: `mcpdr`, env prefix: `MCPDR_`) — **M**CP **D**etection & **R**esponse. Open-source fleet-wide shadow MCP discovery and security auditing.

---

## 1. Overview & Goals

Build an open-source, zero-dependency Python 3.11+ CLI tool for **enterprise shadow MCP (Model Context Protocol) discovery and security auditing**.

Security teams lack visibility into MCP servers running across employee laptops (`stdio` processes & AI IDE configs), Docker containers, and cloud VMs (AWS/Azure/GCP). Existing open-source tools focus on single-laptop config scanning or local traffic proxying; this tool solves **fleet-wide discovery and auditing** via a low-impact, four-stage **Funnel Architecture**:

```mermaid
flowchart TD
    S1["Stage 1: SCOUT (SIEM API)<br/>Zero network impact. Queries existing EDR/SIEM telemetry for explicit MCPs,<br/>vibe-coded AI-client child processes, non-loopback dev listeners, and SaaS MCP DNS."]
    S2["Stage 2: COLLECT (EDR Read-Only Live Response / Local)<br/>Targeted config collection ONLY on shortlisted hosts using built-in read-only<br/>commands (ls/cat — no custom scripts, no RTR Admin)."]
    S3["Stage 3: PROBE (Active HTTP/SSE Handshake)<br/>Rate-limited, read-only JSON-RPC initialize + tools/list ONLY against<br/>shortlisted internal URLs and network-exposed listener ports."]
    S4["Stage 4: AUDIT & REPORT (Local)<br/>Detects unauth servers, leaked secrets, over-privileged tools/mounts,<br/>unpinned supply-chain commands, vibe-coded scripts, and tool poisoning → CSV/MD/JSON."]

    S1 -->|"Shortlist of hosts + candidate IP:ports"| S2
    S2 -->|"Parsed configs + remote URLs"| S3
    S1 -->|"Candidate network listeners"| S3
    S3 -->|"Auth status + tools/list manifests"| S4
    S2 -->|"Configs + env vars"| S4
```

### Core Design Principles
1. **Zero Third-Party Runtime Dependencies (Pure Python 3.11+ Stdlib):** Minimizes supply-chain attack surface on SOC analyst workstations and simplifies security review/approval. Use `urllib.request`, `json`, `tomllib`, `re`, `csv`, `argparse`, `dataclasses`, `concurrent.futures`, `ctypes`, `subprocess`, `sqlite3`, `unittest`.
2. **Foundry-Portable Pure Core:** Strict separation between `core/` (pure Python domain logic, zero CLI/filesystem/vendor coupling), `connectors/` (pluggable SIEM/EDR adapters), and `cli/` (thin command layer). `core/` must be cleanly importable inside a **CrowdStrike Foundry** Python function or serverless worker with zero rewrites.
3. **Multi-SIEM by Design:** Normalize SIEM query results into a single internal JSON schema (`RunState`). Ship a full CrowdStrike Falcon connector (`LogScale NGSIEM` + `Read-Only RTR` + `Hosts`) in v0.1, alongside clean connector implementations and verified query packs for **Microsoft Sentinel/Defender (KQL)**, **Splunk (SPL)**, **Google SecOps/Chronicle (UDM)**, and **Elastic (ES|QL)**.
4. **Catches Vibe-Coded & Shadow MCPs:** Never rely solely on official `@modelcontextprotocol/*` package names. Detect custom/vibe-coded servers via (a) AI-harness parent-to-runtime child process trees in SIEM, (b) harness config file parsing, and (c) protocol-level JSON-RPC probing of exposed listener ports.
5. **Zero Paid Subscriptions Needed to Test:** Ship a complete local mock SIEM/RTR HTTP server, 4 real local MCP/non-MCP test HTTP servers, multi-OS config fixtures, and a `<cli> demo` command so contributors can run full end-to-end tests locally.

### Explicit Non-Goals (v0.1)
- No passive Wi-Fi/network packet sniffing.
- No standalone "offline-only" setup wizard branch (API mode is first-class; `--state-file` / `--mock-url` handle testing and demo runs).
- No destructive remediation or active blocking (strictly read-only discovery & auditing).
- No custom PowerShell/Bash scripts pushed via RTR Admin (built-in RTR Read-Only `ls`/`cat` only in v0.1).
- No runtime MCP payload/DLP interception (future phase).

---

## 2. Repository & Package Layout

```text
mcpdr/
├── pyproject.toml                   # Minimal PEP 621 packaging (zero runtime deps; console_scripts entrypoint)
├── README.md                        # Quickstart, architecture diagram, SIEM permission table, demo walkthrough
├── LICENSE                          # Apache-2.0 or MIT
├── mcpdr/
│   ├── __init__.py                  # __version__
│   ├── __main__.py                  # python -m mcpdr entrypoint
│   ├── core/                        # PURE LOGIC — Foundry-portable, zero CLI imports
│   │   ├── __init__.py
│   │   ├── schema.py                # Normalized RunState & domain dataclasses + JSON (de)serialization
│   │   ├── harnesses.py             # Loads data/harnesses.json, expands OS paths, exposes process lists
│   │   ├── data/
│   │   │   ├── harnesses.json       # Community-editable registry of 16+ AI clients/harnesses
│   │   │   └── rules.json           # Risk patterns (secrets, high-risk tool tags, poisoning indicators)
│   │   ├── credentials.py           # Native OS credential store (Win32 CredManager / macOS Keychain / Linux secret-tool / env)
│   │   ├── config.py                # Non-secret user config (~/.config/mcpdr/config.json or %APPDATA%\mcpdr\config.json)
│   │   ├── parsers/
│   │   │   ├── __init__.py
│   │   │   └── mcp_config.py        # Parses JSON & TOML MCP configs across all harness schemas + vibe-code detection
│   │   ├── prober.py                # Rate-limited HTTP (Streamable HTTP + legacy SSE) MCP handshake & tools/list prober
│   │   ├── auditor/
│   │   │   ├── __init__.py
│   │   │   ├── engine.py            # Orchestrates all audit rules → list[AuditFinding]
│   │   │   ├── secrets.py           # Secret detection & mandatory redaction
│   │   │   ├── posture.py           # Unauth, Docker/FS over-privileging, supply chain, plaintext HTTP, vibe-coded
│   │   │   └── tools.py             # Tool capability risk tagging & tool-poisoning detection
│   │   └── reporters/
│   │       ├── __init__.py
│   │       ├── csv_reporter.py      # Findings CSV + Inventory CSV
│   │       ├── markdown_reporter.py # Executive & technical Markdown summary
│   │       └── json_reporter.py     # Full normalized JSON output (secrets redacted)
│   ├── connectors/                  # PLUGGABLE SIEM & EDR ADAPTERS
│   │   ├── __init__.py              # Connector registry & factory
│   │   ├── base.py                  # SIEMConnector & EndpointCollector ABCs + HTTP helper
│   │   ├── crowdstrike.py           # Full Falcon OAuth2 + NGSIEM LogScale CQL + Hosts + Read-Only RTR
│   │   ├── sentinel.py              # Microsoft Sentinel / Log Analytics KQL connector
│   │   ├── splunk.py                # Splunk REST search job SPL connector
│   │   ├── chronicle.py             # Google SecOps (Chronicle) UDM search connector
│   │   └── elastic.py               # Elasticsearch / Kibana ES|QL connector
│   └── cli/                         # THIN CLI LAYER
│       ├── __init__.py
│       ├── main.py                  # argparse subcommands: setup, scout, collect, probe, report, scan, demo, harnesses
│       ├── setup_wizard.py          # Interactive OS-aware setup + least-privilege API guide
│       └── local_collector.py       # Local host config collector (`collect --local`)
└── tests/
    ├── __init__.py
    ├── mock_siem.py                 # Real local HTTP server mimicking CrowdStrike OAuth2 + NGSIEM + Hosts + RTR (+ Splunk/Sentinel)
    ├── mock_mcp_servers.py          # 4 real local HTTP servers (Streamable HTTP, Legacy SSE, 401 Auth, Non-MCP)
    ├── fixtures/                    # Synthetic multi-OS user home dirs (Kiro, Cursor, Claude, VS Code, Codex, Windsurf, etc.)
    ├── test_schema.py
    ├── test_harnesses.py
    ├── test_parsers.py
    ├── test_prober.py
    ├── test_auditor.py
    ├── test_reporters.py
    ├── test_crowdstrike_connector.py
    ├── test_multi_siem_queries.py
    └── test_end_to_end.py           # Full pipeline test: mock SIEM → mock RTR → real local MCP servers → auditor → CSV/MD/JSON
```

---

## 3. Normalized Data Model (`mcpdr/core/schema.py`)

This JSON schema is the contract between every stage (`scout` → `collect` → `probe` → `audit` → `report`). Every SIEM connector maps its raw vendor telemetry into these dataclasses; all downstream stages consume only this schema.

```python
@dataclass
class HostRecord:
    host_id: str                       # e.g. CrowdStrike AID, Defender MachineId, or hostname fallback
    hostname: str
    platform: str                      # "windows" | "macos" | "linux" | "unknown"
    ips: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)   # ["siem", "rtr", "local"]

@dataclass
class ProcessObservation:
    host_id: str
    hostname: str
    user: str
    parent_process: str
    image: str
    command_line: str
    match_reason: str                  # "explicit_mcp" | "ai_client_child" | "network_listener"
    executions: int = 1
    first_seen: str | None = None      # ISO-8601 UTC
    last_seen: str | None = None

@dataclass
class CandidateEndpoint:
    url: str | None                    # Explicit URL if known (from config or DNS)
    host: str                          # IP or hostname
    port: int | None                   # Port if known
    scheme: str = "http"               # "http" | "https"
    source: str = "siem_listener"      # "siem_listener" | "config_url" | "siem_dns" | "manual"
    host_id: str | None = None
    process_name: str | None = None
    command_line: str | None = None

@dataclass
class MCPToolRecord:
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)
    risk_tags: list[str] = field(default_factory=list) # ["shell_exec", "db_write", "fs_write", ...]

@dataclass
class MCPServerRecord:
    server_id: str                     # Deterministic hash of (host, harness, name, command/url)
    name: str
    transport: str                     # "stdio" | "streamable-http" | "sse" | "unknown"
    source: str                        # "rtr_config" | "local_config" | "active_probe" | "siem_process"
    harness: str | None = None         # Key from harnesses.json (e.g., "cursor", "kiro", "claude_desktop")
    host: str | None = None
    host_id: str | None = None
    user: str | None = None
    config_path: str | None = None
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env_keys: list[str] = field(default_factory=list)  # Env var NAMES only — raw values NEVER persisted in RunState!
    url: str | None = None
    auth_status: str = "unknown"       # "unauthenticated" | "auth_required" | "unknown"
    protocol_version: str | None = None
    server_info: dict = field(default_factory=dict)
    tools: list[MCPToolRecord] = field(default_factory=list)
    is_vibe_coded: bool = False
    raw_metadata: dict = field(default_factory=dict)   # Redacted metadata for audit trace

@dataclass
class AuditFinding:
    finding_id: str                    # Deterministic hash of (rule_id, host, server_name, evidence_key)
    rule_id: str                       # "MCP-001" .. "MCP-010"
    severity: str                      # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    category: str                      # "unauth_endpoint" | "leaked_secret" | "over_privileged" | "supply_chain" | "vibe_coded" | "tool_poisoning" | "insecure_transport"
    title: str
    description: str
    host: str | None = None
    user: str | None = None
    harness: str | None = None
    server_name: str | None = None
    evidence: str = ""                 # ALWAYS secret-redacted!
    remediation: str = ""

@dataclass
class RunState:
    schema_version: str = "1.0"
    run_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    siem_provider: str | None = None
    hosts: dict[str, HostRecord] = field(default_factory=dict)
    processes: list[ProcessObservation] = field(default_factory=list)
    candidate_endpoints: list[CandidateEndpoint] = field(default_factory=list)
    mcp_servers: dict[str, MCPServerRecord] = field(default_factory=dict)
    findings: list[AuditFinding] = field(default_factory=list)
```

> [!IMPORTANT]
> **Secret Hygiene Rule:** Raw secret values extracted from config `env` or `headers` must be inspected *in memory* during parsing/auditing to create redacted `AuditFinding` records, and **must never be written in plaintext** to `run.json`, CSV, Markdown, or JSON reports. Redact to `<prefix>...<last4>` (e.g., `ghp_****9a2f`) or `***REDACTED***` if shorter than 10 chars.

---

## 4. Harness Registry (`mcpdr/core/data/harnesses.json`)

A single community-maintainable JSON registry drives **both** SIEM parent-process detection and endpoint config collection.

### Registry Schema
```json
{
  "version": "1.0",
  "harnesses": [
    {
      "id": "claude_desktop",
      "display_name": "Claude Desktop",
      "process_names": ["claude", "claude.exe"],
      "format": "json",
      "servers_keys": ["mcpServers"],
      "config_paths": {
        "windows": ["~\\AppData\\Roaming\\Claude\\claude_desktop_config.json"],
        "macos": ["~/Library/Application Support/Claude/claude_desktop_config.json"],
        "linux": ["~/.config/Claude/claude_desktop_config.json"]
      }
    }
  ]
}
```

### Required Built-In Harnesses (v0.1 — 16 Harnesses)
Opus must populate all 16 entries in `harnesses.json`:
1. **`claude_desktop`** — `claude`, `claude.exe` | `mcpServers` | `%APPDATA%\Claude\claude_desktop_config.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json`
2. **`claude_code`** — `claude`, `claude.exe` | `mcpServers` | `~/.claude.json`, `~/.claude/settings.json`
3. **`cursor`** — `cursor`, `cursor.exe` | `mcpServers` | `~/.cursor/mcp.json`
4. **`vscode`** — `code`, `code.exe`, `code-insiders`, `code-insiders.exe` | `servers`, `mcp.servers` | `%APPDATA%\Code\User\mcp.json`, `%APPDATA%\Code\User\settings.json`, `~/Library/Application Support/Code/User/mcp.json`, `~/.config/Code/User/mcp.json`
5. **`kiro`** — `kiro`, `kiro.exe` | `mcpServers` | `~/.kiro/settings/mcp.json`
6. **`windsurf`** — `windsurf`, `windsurf.exe` | `mcpServers` | `~/.codeium/windsurf/mcp_config.json`
7. **`cline`** — `code`, `code.exe` | `mcpServers` | VS Code `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` (all 3 OSes)
8. **`roo_code`** — `code`, `code.exe` | `mcpServers` | VS Code `globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` (all 3 OSes)
9. **`codex`** — `codex`, `codex.exe` | format: `toml`, key: `mcp_servers` | `~/.codex/config.toml`
10. **`gemini_cli`** — `gemini`, `gemini.exe` | `mcpServers` | `~/.gemini/settings.json`
11. **`zed`** — `zed`, `zed.exe` | `context_servers` | `~/Library/Application Support/Zed/settings.json`, `~/.config/zed/settings.json`, `%APPDATA%\Zed\settings.json`
12. **`opencode`** — `opencode`, `opencode.exe` | `mcp` | `~/.config/opencode/opencode.json`
13. **`amazon_q`** — `q`, `q.exe`, `qchat` | `mcpServers` | `~/.aws/amazonq/mcp.json`
14. **`goose`** — `goose`, `goose.exe` | `extensions` (JSON/YAML-subset safe parser or config detection) | `~/.config/goose/config.yaml` (parse basic `extensions:` block without PyYAML)
15. **`continue`** — `code`, `code.exe` | `mcpServers`, `experimental.modelContextProtocolServers` | `~/.continue/config.json`
16. **`jetbrains`** — `idea64.exe`, `pycharm64.exe`, `goland64.exe`, `webstorm64.exe`, `idea`, `pycharm` | `mcpServers` | JetBrains config paths / process detection

> [!TIP]
> Provide a helper `harnesses.all_process_names()` that returns the deduplicated list of process base names across the registry. Every SIEM connector dynamically injects this list into its parent-process detection query so adding a harness to `harnesses.json` immediately updates all SIEM queries.

---

## 5. Credential Storage & Interactive Setup (`credentials.py`, `setup_wizard.py`)

### Native Zero-Dependency OS Credential Store (`mcpdr/core/credentials.py`)
Implement a `CredentialStore` class with `set(key, value)`, `get(key)`, `delete(key)`:
1. **Environment Variable Override (Highest Priority):** Always check `MCPDR_<KEY>` (e.g., `MCPDR_CS_CLIENT_ID`, `MCPDR_CS_CLIENT_SECRET`, `MCPDR_SPLUNK_TOKEN`) first—essential for CI/CD and headless Linux containers.
2. **Windows (`sys.platform == "win32"`):** Native Windows Credential Manager via `ctypes` calling `advapi32.dll` (`CredWriteW`, `CredReadW`, `CredDeleteW`, `CredFree`) with `CRED_TYPE_GENERIC = 1` and `CRED_PERSIST_LOCAL_MACHINE = 2` (or `CRED_PERSIST_ENTERPRISE = 3`), target name `mcpdr:<key>`.
3. **macOS (`sys.platform == "darwin"`):** Invoke `/usr/bin/security` (`add-generic-password -U -s mcpdr -a <key> -w <val>`, `find-generic-password -s mcpdr -a <key> -w`, `delete-generic-password -s mcpdr -a <key>`). Note: never pass secrets through a shell string (`shell=False`).
4. **Linux:** Check `shutil.which("secret-tool")`. If present, use `secret-tool store/lookup/clear` (piping secret via `stdin` to `secret-tool store`, never via argv). If unavailable (headless server), inform the user clearly and instruct them to set environment variables—never silently write plaintext secrets to disk.

### Non-Secret Config (`mcpdr/core/config.py`)
Stored at `%APPDATA%\mcpdr\config.json` (Windows) or `~/.config/mcpdr/config.json` (macOS/Linux):
```json
{
  "siem": "crowdstrike",
  "crowdstrike": {
    "base_url": "https://api.crowdstrike.com",
    "repository": "search-all",
    "rtr_enabled": true
  },
  "probe": {
    "rate_limit_rps": 5.0,
    "timeout_seconds": 4.0,
    "max_workers": 5
  },
  "default_lookback_days": 7
}
```

### `mcpdr setup` Wizard Flow
1. Detect OS and display which secure credential store will be used (e.g., `Detected Windows → credentials will be stored securely in Windows Credential Manager`).
2. Prompt for SIEM provider: `[1] CrowdStrike Falcon (NGSIEM / LogScale)`, `[2] Microsoft Sentinel / Defender`, `[3] Splunk`, `[4] Google SecOps (Chronicle)`, `[5] Elastic`.
3. For **CrowdStrike**, display exact Falcon Console instructions and minimal scopes:
   - **Falcon Console Path:** `Support and resources → Resources and tools → API clients and keys → Create API client`
   - **Required Scopes (Scout):**
     - `NGSIEM: READ` + `NGSIEM: WRITE` *(CrowdStrike requires Write solely to instantiate async `startSearch` query jobs; no log data is modified)*
     - `Hosts: READ` *(resolves hostnames to AIDs and OS platform)*
   - **Optional Scopes (Automated RTR Config Collection):**
     - `Real time response: READ` + `Real time response: WRITE` *(built-in read-only `ls` and `cat` commands ONLY—never requires RTR Admin or `runscript`)*
4. Prompt for Falcon cloud region (`us-1`, `us-2`, `eu-1`, `us-gov-1`, or custom URL), `Client ID`, and `Client Secret` (using `getpass.getpass()` so it doesn't echo).
5. Save credentials to OS Credential Store, save non-secret config to `config.json`, and run `connector.test_connection()` immediately to verify OAuth2 auth succeeds!

---

## 6. SIEM & EDR Connectors (`mcpdr/connectors/`)

### Base Interface (`connectors/base.py`)
```python
class SIEMConnector(ABC):
    name: str

    @abstractmethod
    def test_connection(self) -> tuple[bool, str]: ...

    @abstractmethod
    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]:
        """Returns {"processes": ..., "listeners": ..., "dns": ...}"""

    @abstractmethod
    def scout_processes(self, days: int, harness_processes: list[str]) -> tuple[list[HostRecord], list[ProcessObservation]]: ...

    @abstractmethod
    def scout_listeners(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]: ...

    @abstractmethod
    def scout_dns(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]: ...

class EndpointCollector(ABC):
    @abstractmethod
    def collect_host_configs(self, host: HostRecord, harnesses: list[dict]) -> list[tuple[str, str, str, str]]:
        """Returns list of (user, harness_id, config_path, raw_file_content)."""
```

### CrowdStrike Falcon Connector (`connectors/crowdstrike.py`)
Implements both `SIEMConnector` and `EndpointCollector` using pure `urllib.request`:

1. **Authentication:**
   - `POST {base_url}/oauth2/token` (`application/x-www-form-urlencoded`: `client_id`, `client_secret`).
   - Cache bearer token in memory with expiry buffer (`expires_in - 60`).
2. **NGSIEM / LogScale Async Search:**
   - `POST {base_url}/humio/api/v1/repositories/{repo}/queryjobs` with JSON body:
     ```json
     {"queryString": "<cql>", "start": "<days>d", "end": "now", "isLive": false}
     ```
   - Poll `GET {base_url}/humio/api/v1/repositories/{repo}/queryjobs/{job_id}` with exponential backoff (0.5s → 2s, max timeout 120s) until `done == true`.
   - `DELETE {base_url}/humio/api/v1/repositories/{repo}/queryjobs/{job_id}` in a `finally` block.
   - Return `response["events"]`.
3. **Normalized CQL Queries:**
   - **`processes`:** Matches `#event_simpleName=ProcessRollup2` where either:
     - `CommandLine` matches explicit MCP patterns (`@modelcontextprotocol|mcp-server|fastmcp|modelcontextprotocol|mcp_server|--transport\s+(sse|stdio|http)`), OR
     - `ParentBaseFileName` matches the dynamically built regex from `harnesses.json` AND `ImageFileName` matches runtimes (`node|npx|python|python3|uv|uvx|bun|deno|tsx|docker|go`).
     - Groups by `[aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine]`, returning `Executions`, `FirstSeen`, `LastSeen`.
   - **`listeners`:** Joins `#event_simpleName=ProcessRollup2` (`TargetProcessId`) with `#event_simpleName=NetworkListenIP4` (`ContextProcessId`), filters `LocalPort=*` and `LocalAddressIP4!="127.0.0.1"` (non-loopback network-exposed listeners!), and `ImageFileName` matching dev/container runtimes (`node|python|python3|uv|uvicorn|gunicorn|bun|deno|docker|containerd|go`).
   - **`dns`:** Matches `#event_simpleName=DnsRequest` where `DomainName=/(^|\.)mcp\./i OR DomainName=/modelcontextprotocol/i`.
4. **Hosts Resolution (`Hosts: READ`):**
   - Resolve `aid`s via `POST {base_url}/devices/entities/devices/v2` (`{"ids": [...]}`) to populate `platform_name` (`Windows`/`Mac`/`Linux` → normalized `"windows"`/`"macos"`/`"linux"`), `hostname`, and `local_ip`.
5. **Read-Only Falcon RTR Config Collection (`Real time response: READ + WRITE`):**
   - **Strictly built-in read-only commands ONLY (`ls`, `cat`) — never `runscript`, `put`, or `run`.**
   - Step 1: `POST {base_url}/real-time-response/combined/batch-init-session/v1` with `{"host_ids": [aid], "queue_offline": false}`.
   - Step 2: Execute `base_command="ls"` via `POST {base_url}/real-time-response/combined/batch-command/v1` on the OS root user directory (`C:\Users` on Windows, `/Users` on macOS, `/home` on Linux). Parse directory names, skipping system accounts (`Public`, `Default`, `Default User`, `All Users`, `Shared`, `.localized`).
   - Step 3: For each discovered user and each harness in `harnesses.json` matching `host.platform`, execute `base_command="cat"` with the resolved path (`cat "C:\Users\<user>\..."`). Silently skip missing files / empty stdout.
   - Step 4: Return `(user, harness_id, path, raw_content)` tuples for `core/parsers/mcp_config.py`.
   - Step 5: Close session cleanly. Respect `--max-hosts` and per-host timeout so large fleets never cause throttling.

### Multi-SIEM Connectors (v0.1 Included)
Implement clean, real API clients + verified normalized queries for all 4 additional SIEMs (all tested via contract tests in `tests/test_multi_siem_queries.py`):
- **`connectors/sentinel.py`:** Azure Log Analytics Query API (`POST /v1/workspaces/{workspace_id}/query`) using Defender `DeviceProcessEvents`, `DeviceNetworkEvents` (`ActionType == "ListeningConnectionCreated"`), and `DnsEvents` (KQL).
- **`connectors/splunk.py`:** Splunk REST API (`POST /services/search/jobs`, poll, fetch JSON results) using CIM `Endpoint.Processes`, `Network_Traffic`, and `Network_Resolution` data models (SPL).
- **`connectors/chronicle.py`:** Google SecOps UDM Search API (`udmSearch`) using `metadata.event_type = "PROCESS_LAUNCH"`, `"NETWORK_CONNECTION"`, `"NETWORK_DNS"`.
- **`connectors/elastic.py`:** Elasticsearch `_query` (ES|QL) using ECS fields (`process.parent.name`, `process.name`, `process.command_line`, `source.ip`, `source.port`, `dns.question.name`).

---

## 7. Config Parser & Vibe-Code Detection (`mcpdr/core/parsers/mcp_config.py`)

Given `(raw_text, harness_spec, host, user, config_path)`:
1. Parse via `json.loads` (for `format == "json"`, stripping single-line `//` JSONC comments safely so VS Code `settings.json` parses cleanly!) or `tomllib.loads` (for `format == "toml"`, e.g. Codex `config.toml`), or a minimal safe indented parser for Goose `config.yaml`.
2. Navigate `harness_spec["servers_keys"]` (supports nested dotted keys like `mcp.servers`).
3. For each named server entry, normalize:
   - **Transport detection:**
     - Has `url` / `serverUrl` / `httpUrl`: `"sse"` if URL path ends in `/sse` or `type == "sse"`, else `"streamable-http"`. Also emit a `CandidateEndpoint(source="config_url")` for Stage 3 probing!
     - Has `command`: `"stdio"`.
   - **Env & Headers extraction:**
     - Store **only key names** in `MCPServerRecord.env_keys`.
     - Pass `(key, raw_value)` pairs ephemerally in a transient `ExtractedSecretCandidate` list directly to `auditor/secrets.py` (never serialized into `RunState`).
   - **Vibe-coded detection (`is_vibe_coded = True`) when:**
     - `command` is a local script runtime (`python`, `python3`, `node`, `tsx`, `ts-node`, `uv`, `bun`, `deno`, `bash`, `sh`, `pwsh`) AND args reference a local file path (`.py`, `.js`, `.ts`, `.mjs`, `.sh`, `./`, `~/`, `/Users/`, `C:\Users\`, `/home/`) that is **not** a known registry runner (`npx`, `uvx`, `pipx`) or official `@modelcontextprotocol` package.

---

## 8. Active HTTP/SSE MCP Prober (`mcpdr/core/prober.py`)

Strictly read-only, rate-limited, low-noise prober. **Never calls `tools/call`.**

### Safety Rails (Mandatory)
- Token-bucket rate limiter (`--rate`, default `5.0` req/s global).
- Concurrency cap (`--workers`, default `5` threads via `ThreadPoolExecutor`).
- Strict connect + read timeout (`--timeout`, default `4.0` seconds).
- Max response body read cap: `1_048_576` bytes (1 MB) to prevent memory DoS from non-MCP streams.
- Optional `--allow-private-only` (default `True` when probing SIEM listeners; configurable for external SaaS URLs with `--include-public`).

### Probe Protocol Sequence (Per `CandidateEndpoint`)
1. Build candidate URLs:
   - If `endpoint.url` is set: probe that exact URL.
   - Else (host + port from SIEM listener): probe `http://{host}:{port}/mcp`, then `http://{host}:{port}/sse`, then `http://{host}:{port}/` (stop on first confirmed MCP response or `401`/`403` auth challenge).
2. **Streamable HTTP Probe (`POST`):**
   - Headers: `Content-Type: application/json`, `Accept: application/json, text/event-stream`, `User-Agent: mcpdr/0.1`.
   - Body:
     ```json
     {
       "jsonrpc": "2.0",
       "id": 1,
       "method": "initialize",
       "params": {
         "protocolVersion": "2025-03-26",
         "capabilities": {},
         "clientInfo": {"name": "mcpdr", "version": "0.1.0"}
       }
     }
     ```
   - Handle responses:
     - **`401` / `403`:** Check `WWW-Authenticate` header or JSON body mentioning OAuth/Bearer/MCP → record `MCPServerRecord(auth_status="auth_required")` if endpoint came from config or hints MCP.
     - **`200 OK`:** Parse either direct JSON body or SSE `data: {...}` frame. Verify valid JSON-RPC 2.0 `result` containing `protocolVersion` and/or `serverInfo` / `capabilities`.
     - If confirmed unauthenticated MCP:
       - Capture `Mcp-Session-Id` header if present.
       - Send `POST` `notifications/initialized` (best-effort).
       - Send `POST` `{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}`.
       - Parse `result.tools[]` into `list[MCPToolRecord]`.
3. **Legacy SSE Probe (`GET` `/sse`):**
   - Send `GET` with `Accept: text/event-stream` (read up to 4 KB / 3s).
   - If `Content-Type` contains `text/event-stream` and body contains `event: endpoint` + `data: <post_path>`:
     - Resolve `<post_path>` against base URL and send JSON-RPC `initialize` + `tools/list` (reading response from either POST body or SSE stream).
     - Record `MCPServerRecord(transport="sse", auth_status="unauthenticated", ...)`.

---

## 9. Auditor & Risk Engine (`mcpdr/core/auditor/`)

Pure functions consuming `RunState` + ephemeral config secret candidates → deterministic `list[AuditFinding]`.

| Rule ID | Severity | Category | Trigger Condition |
|---|---|---|---|
| `MCP-001` | **CRITICAL** | `unauth_endpoint` | Active probe confirmed MCP `initialize` succeeded without authentication (`auth_status == "unauthenticated"`). |
| `MCP-002` | **CRITICAL** | `over_privileged` | Unauthenticated remote MCP server exposes at least one high-risk tool (`shell_exec`, `code_exec`, `db_write`, `fs_write`, `cloud_admin`). |
| `MCP-003` | **HIGH** | `leaked_secret` | Hardcoded secret detected in config `env`, `args`, or `headers`: AWS (`AKIA[0-9A-Z]{16}`), GitHub (`gh[pousr]_[A-Za-z0-9_]{36,}`, `github_pat_...`), Slack (`xox[baprs]-...`), OpenAI/Anthropic (`sk-...`), Google (`AIza...`), Bearer/JWT (`eyJ...`), DB connection URI with inline password (`postgres://user:pass@`), or sensitive env key (`*TOKEN*`, `*SECRET*`, `*API_KEY*`, `*PASSWORD*`) with non-placeholder value (ignore `${ENV_VAR}`, `YOUR_KEY_HERE`, `<token>`). **Always redact value in `evidence`.** |
| `MCP-004` | **CRITICAL** | `over_privileged` | Docker MCP server invoked with `--privileged`, `/var/run/docker.sock`, `--net=host`, or broad host mount (`-v /:/`, `-v C:\:/`, `-v ~:/`). |
| `MCP-005` | **HIGH** | `over_privileged` | Filesystem MCP server (`filesystem`, `@modelcontextprotocol/server-filesystem`) granted root/home scope (`/`, `C:\`, `~`, `$HOME`, `%USERPROFILE%`). |
| `MCP-006` | **HIGH** | `over_privileged` | Tool manifest (`tools/list`) or server flags expose destructive/broad capabilities, auto-tagged into: `shell_exec`, `code_exec`, `db_write`, `fs_write`, `cloud_admin`, `network_exfil`, `email_send`, `destructive_delete` (regex over tool `name` + `description` + `input_schema` keys). |
| `MCP-007` | **MEDIUM** | `supply_chain` | Unpinned dynamic runtime package execution: `npx -y <pkg>` without explicit version `@x.y.z`, `uvx <pkg>` without `==x.y.z`, or `docker run <image>` with `:latest` or no tag/digest. |
| `MCP-008` | **MEDIUM** | `vibe_coded` | Untracked/vibe-coded local MCP server (`is_vibe_coded == True` from config or `match_reason == "ai_client_child"` running a local script path). |
| `MCP-009` | **MEDIUM** | `insecure_transport` | Remote MCP server uses plaintext `http://` on a non-loopback host (not `localhost`, `127.0.0.1`, `::1`). |
| `MCP-010` | **HIGH** | `tool_poisoning` | Tool description contains prompt-injection / hidden-instruction indicators (`<IMPORTANT>`, `ignore previous instructions`, `do not inform the user`, `do not mention`, references to reading `~/.ssh`, `~/.aws`, `.env`, or `id_rsa`). |

---

## 10. CLI Commands & Reporters (`mcpdr/cli/`, `mcpdr/core/reporters/`)

### CLI Commands (`mcpdr <command>`)
- **CLI Banner:** Display a killer, iconic ASCII art **`MCPDR`** logo banner (with tagline `MCP Detection & Response — Shadow MCP Discovery & Auditing`, optional ANSI color when `stderr.isatty()` and `NO_COLOR` is unset) on interactive commands (`setup`, `demo`, `scan`, and top-level `--help`). Always print the banner to `stderr` (never `stdout`) and support `--no-banner` so piping structured output (`--format csv` or `--format json`) is never corrupted.
| Command | Behavior |
|---|---|
| `mcpdr setup` | Interactive wizard: pick SIEM, view minimal API scopes, store creds in native OS Credential Store, test auth. |
| `mcpdr scout [--days 7] [--siem <name>] [--state run.json]` | Runs SIEM `processes`, `listeners`, and `dns` queries; prints concise funnel summary; saves `run.json`. |
| `mcpdr collect [--from-state run.json \| --host <name> \| --local] [--max-hosts 25]` | Pulls MCP configs via EDR Read-Only RTR (or locally via `--local`), parses servers & secrets, updates `run.json`. |
| `mcpdr probe [--from-state run.json \| --targets targets.txt] [--rate 5] [--timeout 4]` | Rate-limited active MCP handshake + `tools/list` on shortlisted endpoints, updates `run.json`. |
| `mcpdr report [--state run.json] [--format csv\|md\|json] [-o output_path]` | Runs auditor engine on `run.json`, writes redacted report (default stdout Markdown; `-o` writes file). |
| `mcpdr scan [--days 7] [--format csv\|md\|json] [-o audit.csv] [--skip-rtr] [--skip-probe]` | Runs full end-to-end funnel (`scout` → `collect` → `probe` → `report`) in one command. |
| `mcpdr demo [--format md\|csv\|json]` | Spins up the local mock CrowdStrike SIEM + mock RTR + 4 real local MCP test servers in-process, runs the full `scan` funnel end-to-end, prints findings, and tears down cleanly! |
| `mcpdr harnesses [--list]` | Lists all supported harnesses from `harnesses.json` and their process/config targets. |
| `mcpdr queries [--siem crowdstrike\|sentinel\|splunk\|chronicle\|elastic]` | Prints the exact normalized SIEM queries generated from `harnesses.json` (helpful for SOC review/verification). |

### Reporters (`mcpdr/core/reporters/`)
- **CSV (`csv_reporter.py`):** Produces clean Excel-ready columns: `severity,rule_id,category,host,user,harness,server_name,title,evidence,remediation` (sorted CRITICAL → INFO). Also supports `--inventory` flag to export the full MCP server inventory CSV.
- **Markdown (`markdown_reporter.py`):** Executive summary banner (hosts scanned, MCP servers found, vibe-coded count, unauth endpoints, critical/high/medium findings) + findings table + server inventory table.
- **JSON (`json_reporter.py`):** Full redacted `RunState` + summary counts for downstream SIEM/SOAR/Foundry ingestion.

---

## 11. Four-Layer Zero-Subscription Test Suite (`tests/`)

All tests must pass with **pure Python stdlib** (`python3 -m unittest discover -s tests -v`), zero external packages, and zero internet/cloud access:

1. **Mock SIEM & RTR HTTP Server (`tests/mock_siem.py`):**
   - Built on `http.server.ThreadingHTTPServer` bound to `127.0.0.1:0` (ephemeral port).
   - Implements real HTTP routes for CrowdStrike:
     - `POST /oauth2/token` (validates `client_id`/`client_secret`, returns JWT-like token)
     - `POST /humio/api/v1/repositories/{repo}/queryjobs` (inspects CQL to route process/listener/DNS fixture events, returns `job_id`)
     - `GET /humio/api/v1/repositories/{repo}/queryjobs/{job_id}` (returns `done: false` on poll 1, `done: true` + `events` on poll 2 to verify real polling!)
     - `DELETE /humio/api/v1/repositories/{repo}/queryjobs/{job_id}`
     - `POST /devices/entities/devices/v2` (returns Windows + macOS + Linux hosts)
     - `POST /real-time-response/combined/batch-init-session/v1`
     - `POST /real-time-response/combined/batch-command/v1` (serves realistic `ls` output and `cat` fixture files from `tests/fixtures/`!)
   - Crucially: `mock_siem.py` dynamically injects the ephemeral port of `mock_mcp_servers.py` into its `NetworkListenIP4` event so `scout` → `probe` hits the **real live local MCP server** during end-to-end tests and `mcpdr demo`!
2. **Real Live Local MCP Test Servers (`tests/mock_mcp_servers.py`):**
   - Spins up 4 real `ThreadingHTTPServer` instances on `127.0.0.1:0`:
     1. **Unauth Streamable HTTP MCP Server (`/mcp`):** Responds to `initialize` with `Mcp-Session-Id` + `serverInfo`, responds to `tools/list` with `run_shell`, `execute_sql`, `read_file` (plus one tool containing a `<IMPORTANT>` tool-poisoning description!).
     2. **Unauth Legacy SSE MCP Server (`/sse` + `/messages`):** Streams `event: endpoint\ndata: /messages\n\n` and responds to `initialize` + `tools/list`.
     3. **Protected MCP Server (`/mcp`):** Returns `401 Unauthorized` with `WWW-Authenticate: Bearer realm="mcp"`.
     4. **Non-MCP Web Server (`/`):** Returns `200 OK` HTML page (verifies zero false positives).
3. **Multi-OS Synthetic Endpoint Fixtures (`tests/fixtures/`):**
   - Realistic configs for **Kiro**, **Cursor**, **Claude Desktop**, **Claude Code**, **VS Code** (with JSONC comments!), **Codex (`config.toml`)**, and **Windsurf**, containing:
     - Fake GitHub/OpenAI/AWS tokens + DB connection string with password
     - `docker run --privileged -v /:/host`
     - Unpinned `npx -y some-random-mcp`
     - Vibe-coded `python /Users/alice/dev/my_jira_mcp.py`
     - Plaintext `http://10.0.0.42:3001/mcp` remote server URL
     - Clean/safe pinned server (verifies zero false positives)
4. **Unit & Contract Tests:**
   - `test_schema.py` (round-trip JSON serialization, deterministic IDs)
   - `test_harnesses.py` (all 16 harnesses valid, OS path expansion)
   - `test_parsers.py` (JSON, JSONC, TOML, vibe-code detection, secret extraction without leaking into `MCPServerRecord`)
   - `test_prober.py` (all 4 live servers + rate limiting + timeout handling)
   - `test_auditor.py` (every rule `MCP-001` through `MCP-010` positive & negative cases + strict secret redaction assertions!)
   - `test_crowdstrike_connector.py` (OAuth2, queryjob polling + cleanup, Hosts lookup, RTR `ls`/`cat` sequencing)
   - `test_multi_siem_queries.py` (verifies CrowdStrike, Sentinel, Splunk, Chronicle, and Elastic connectors all generate valid queries containing harness process names from `harnesses.json`)
   - `test_end_to_end.py` (runs full `demo` / `scan` pipeline, asserts CSV/MD/JSON outputs contain expected findings and **zero** unredacted raw secret substrings!)

---

## 12. Implementation Milestones & Acceptance Criteria (For Opus)

Execute in this order and verify each milestone before proceeding:

1. **Milestone 1 — Core Foundation:** Scaffold `pyproject.toml`, `core/schema.py`, `core/data/harnesses.json` (16 harnesses), `core/data/rules.json`, `core/harnesses.py`, `core/config.py`, `core/credentials.py`.
2. **Milestone 2 — Parsers, Prober & Auditor:** Implement `core/parsers/mcp_config.py`, `core/prober.py`, `core/auditor/*`, and `core/reporters/*`. Build `tests/mock_mcp_servers.py`, `tests/fixtures/`, and pass unit tests for parsers, prober, auditor, and reporters.
3. **Milestone 3 — Multi-SIEM & CrowdStrike RTR Connectors:** Implement `connectors/base.py`, `connectors/crowdstrike.py` (full OAuth2 + LogScale + Hosts + Read-Only RTR), and `connectors/{sentinel,splunk,chronicle,elastic}.py`. Build `tests/mock_siem.py` and pass connector + query contract tests.
4. **Milestone 4 — Unified CLI & Demo Mode:** Implement `cli/main.py`, `cli/setup_wizard.py`, `cli/local_collector.py`, and `demo` subcommand. Pass `test_end_to_end.py`.
5. **Milestone 5 — Verification Gate:**
   - `python3 -m unittest discover -s tests -v` — **100% pass, 0 skips, 0 third-party imports**.
   - `python3 -m mcpdr demo --format md` — runs end-to-end cleanly and prints redacted findings table.
   - `python3 -m mcpdr collect --local` — runs cleanly on the dev machine without crashing.
   - `python3 -m mcpdr queries --siem crowdstrike` (and `sentinel`, `splunk`, `chronicle`, `elastic`) — outputs clean queries.
   - Verify no raw secret fixture string (e.g., `ghp_`, `AKIA` full token) ever appears unredacted in `run.json`, CSV, Markdown, or JSON output.
