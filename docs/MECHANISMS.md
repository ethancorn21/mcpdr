# Mechanisms of Action

This document explains the exact technical behavior of each stage in MCPDR's four-stage discovery and auditing funnel, grounded in the implementation under `mcpdr/core/` and `mcpdr/connectors/`.

---

## 1. Funnel Pipeline & Shared State (`RunState`)

MCPDR operates as a deterministic funnel designed to minimize endpoint touches and network traffic by narrowing broad telemetry down to high-signal targets before active collection or probing.

```mermaid
flowchart TD
    S1["Stage 1: SCOUT<br/>SIEM Queries (processes, listeners, dns)"]
    S2["Stage 2: COLLECT<br/>Shortlisted Hosts → Config Parsing"]
    S3["Stage 3: PROBE<br/>Shortlisted Endpoints → MCP Handshake"]
    S4["Stage 4: AUDIT & REPORT<br/>Process Promotion + 10 Rules → MD/CSV/JSON"]
    RS[("RunState (run.json)<br/>hosts, processes, candidate_endpoints,<br/>mcp_servers, findings")]

    S1 -->|"HostRecord, ProcessObservation,<br/>CandidateEndpoint, CLI MCP-003"| RS
    RS -->|"Top-N Ranked Hosts<br/>(shortlist_hosts)"| S2
    S2 -->|"MCPServerRecord, CandidateEndpoint,<br/>Config MCP-003"| RS
    RS -->|"CandidateEndpoints"| S3
    S3 -->|"auth_status, server_info,<br/>MCPToolRecord[]"| RS
    RS --> S4
    S4 -->|"MCP-001..MCP-010"| RS
```

Every stage reads from and enriches a single normalized `RunState` schema (`mcpdr/core/schema.py`):
- **`hosts`**: Map of `host_id` → `HostRecord` (hostname, normalized OS platform `windows`/`macos`/`linux`/`unknown`, IPs, discovered usernames, discovery sources).
- **`processes`**: Deduplicated `ProcessObservation` entries from SIEM telemetry, tagged with `match_reason` (`explicit_mcp`, `ai_client_child`, or `network_listener`).
- **`candidate_endpoints`**: Deduplicated `CandidateEndpoint` records discovered via SIEM network listeners, SIEM DNS lookups, parsed MCP config URLs, or `--targets` files.
- **`mcp_servers`**: Map of deterministic `server_id` → `MCPServerRecord` (transport, source, harness, host, user, command/args, env key names only, URL, auth status, protocol version, `tools[]`, `is_vibe_coded`).
- **`findings`**: Deduplicated, severity-sorted `AuditFinding` entries (`MCP-001` through `MCP-010`).

---

## 2. Stage 1: SIEM Scouting (`scout`)

Implemented in `mcpdr/core/pipeline.py` (`run_scout`) and `mcpdr/connectors/*.py`.

### 2.1 Three Normalized Detection Queries
Every SIEM connector generates and executes three read-only queries covering all three MCP deployment patterns:

1. **Process Execution (`processes`)** — Catches both official and custom ("vibe-coded") local MCP servers:
   - **`explicit_mcp`**: Command line matches known MCP signatures from `mcpdr/core/data/rules.json` (`@modelcontextprotocol`, `mcp-server`, `fastmcp`, `modelcontextprotocol`, `mcp_server`, `--transport (sse|stdio|http)`, or `*-mcp` / `*_mcp` tokens).
   - **`ai_client_child`**: Parent process matches any process stem from the 16-client registry in `mcpdr/core/data/harnesses.json` (e.g., `claude`, `cursor`, `code`, `kiro`, `windsurf`, `zed`, `codex`, `gemini`, `opencode`, `goose`, `idea64`) **and** child image matches a script/container runtime (`node`, `npx`, `python`, `python3`, `uv`, `uvx`, `bun`, `deno`, `tsx`, `docker`, `go`). This catches custom local scripts like `python ~/my_jira_hack.py` even when "mcp" never appears in the command line.
2. **Exposed Network Listeners (`listeners`)** — Catches remote/Docker/VM HTTP or SSE MCP servers:
   - Correlates process creation events with listening socket events on non-loopback addresses (excluding `127.0.0.1` and `::1`), filtered to dev/container runtimes (`node`, `python`, `python3`, `uv`, `uvicorn`, `gunicorn`, `bun`, `deno`, `docker`, `docker-proxy`, `com.docker.backend`, `containerd`, `go`).
   - Emits `CandidateEndpoint(source="siem_listener")` records for Stage 3 probing.
3. **Hosted SaaS MCP DNS (`dns`)** — Catches third-party remote MCP usage:
   - Matches DNS queries for `(^|\.)mcp\.` or `modelcontextprotocol`.
   - Emits `CandidateEndpoint(source="siem_dns", scheme="https")` records.

### 2.2 Connector-Specific Mechanisms

| Connector | Query Language | Telemetry / Tables Queried | Execution Mechanism |
| --- | --- | --- | --- |
| `crowdstrike` | LogScale CQL | `#event_simpleName=ProcessRollup2`, `NetworkListenIP4`/`IP6` (joined on `[aid, TargetProcessId]` = `[aid, ContextProcessId]`), `DnsRequest` | OAuth2 `/oauth2/token` → async `/humio/api/v1/repositories/{repo}/queryjobs` with exponential backoff polling (0.5s → 2s, 120s timeout) + `DELETE` cleanup; enriches hosts via `/devices/entities/devices/v2`. |
| `sentinel` | KQL | `DeviceProcessEvents`, `DeviceNetworkEvents` (`ListeningConnectionCreated`), `DnsEvents` | Azure AD client-credentials token → synchronous `POST /v1/workspaces/{id}/query`. |
| `splunk` | SPL | CIM `Endpoint.Processes`, `Network_Traffic`, `Network_Resolution` | Bearer token → async `/services/search/jobs`, poll until `isDone`, fetch `/services/search/v2/jobs/{sid}/results`. |
| `chronicle` | UDM Search | `PROCESS_LAUNCH`, `NETWORK_CONNECTION`, `NETWORK_DNS` | Bearer token → `udmSearch` against `{region}-chronicle.googleapis.com`. |
| `elastic` | ES\|QL | `logs-endpoint.events.*` (ECS process, network destination, DNS fields) | `ApiKey` auth → synchronous `POST /_query`. |

### 2.3 Inline Process Secret Auditing & Resilience
- During `ingest_processes()`, every observed `CommandLine` is scanned **in memory** for inline secrets (`process_secret_findings`) before `RunState.add_processes()` redacts and stores the observation.
- If one or two of the three SIEM queries fail (e.g., DNS telemetry not ingested), `run_scout` records warnings and continues with the remaining queries; it fails the stage (`StageFailed`) only if all three fail.

---

## 3. Stage 2: Targeted Endpoint Config Collection (`collect`)

Implemented in `mcpdr/core/pipeline.py` (`shortlist_hosts`, `run_collect`), `mcpdr/connectors/crowdstrike.py`, `mcpdr/cli/local_collector.py`, and `mcpdr/core/parsers/mcp_config.py`.

### 3.1 Host Shortlisting
Before touching any endpoint, `shortlist_hosts(state, max_hosts)` ranks discovered hosts deterministically by signal strength:
- `+3` points per `explicit_mcp` process observation
- `+2` points per `ai_client_child` process observation
- `+1` point per `candidate_endpoint` linked to that host

Only the top `--max-hosts` hosts (default `25`) are contacted.

### 3.2 CrowdStrike Read-Only RTR Mechanism
MCPDR does **not** upload or execute PowerShell, Bash, or binary payloads on endpoints. Instead, `CrowdStrikeConnector.collect_host_configs()` uses Falcon's sensor-native read-only RTR commands over HTTPS:

1. **Platform Check:** Verifies `host.platform` (`windows`, `macos`, or `linux`, resolved via `Hosts: READ`).
2. **Session Init:** Opens a batch RTR session (`POST /real-time-response/combined/batch-init-session/v1`) with `queue_offline: false` (offline hosts are skipped, never queued).
3. **User Enumeration:** Runs built-in `ls` on the OS user root (`C:\Users`, `/Users`, or `/home`). Parses Windows `<Directory>`, POSIX `ls -l`, and plain listings while skipping system profiles (`Public`, `Default`, `Default User`, `All Users`, `Shared`, etc.) and dotfiles. On Linux, also checks `root`.
4. **Config Reads:** Loops locally in Python over discovered users (capped at `MAX_USERS_PER_HOST = 20`) and the OS-specific paths in `harnesses.json`, issuing built-in `cat "<path>"` per candidate file. Missing files return empty stdout and are skipped.
5. **Cleanup:** Always closes the RTR session via `DELETE /real-time-response/entities/sessions/v1` in a `finally` block.

### 3.3 Local Collection (`--local`)
`LocalCollector` reads the exact same `harnesses.json` paths directly from the current user's home directory (`Path.home()`) using standard Python file I/O, requiring no SIEM or RTR credentials.

### 3.4 Multi-Format Config Parsing & Vibe-Code Detection
`parse_config()` supports all 16 harnesses in `mcpdr/core/data/harnesses.json`:
- **JSON & JSONC** (strips `//` and `/* ... */` comments outside strings so VS Code `settings.json` parses cleanly).
- **TOML** via stdlib `tomllib` (e.g., Codex `~/.codex/config.toml`).
- **Simple YAML** via a safe stdlib indented subset parser `mcpdr/core/parsers/simple_yaml.py` (e.g., Goose `~/.config/goose/config.yaml`).

For every configured server entry:
- **Transport classification:** Entries with `url`/`serverUrl`/`httpUrl` are classified as `sse` (if path ends in `/sse` or `type == "sse"`) or `streamable-http`, and emit a sanitized `CandidateEndpoint(source="config_url")` for Stage 3 probing. Entries with `command` are classified as `stdio`.
- **Secret extraction:** `env` values, HTTP `headers`, sensitive CLI `args`, and URL credentials are inspected in memory as transient `ExtractedSecretCandidate` objects to generate redacted `MCP-003` findings. Only **key names** (`env_keys`) are retained in `MCPServerRecord`.
- **Vibe-coded detection (`is_vibe_coded`):** Flags servers whose effective command runs a local script interpreter (`python`, `node`, `tsx`, `ts-node`, `uv`, `bun`, `deno`, `bash`, `sh`, `zsh`, `pwsh`, `powershell`) pointing at a local script file (`.py`, `.js`, `.ts`, `.mjs`, `.cjs`, `.tsx`, `.sh`, `.ps1`, or relative/home path) rather than an official/registry package runner (`npx`, `uvx`, `pipx`, `@modelcontextprotocol/*`).

---

## 4. Stage 3: Active HTTP/SSE MCP Probing (`probe`)

Implemented in `mcpdr/core/prober.py`.

The prober determines whether shortlisted network endpoints actually speak MCP, whether authentication is enforced, and what tools they expose—strictly read-only.

```mermaid
sequenceDiagram
    participant P as MCPDR Prober
    participant S as Candidate Endpoint

    Note over P: Check ScopePolicy (block metadata/public)<br/>Acquire TokenBucket slot (default 5 req/s)

    alt Streamable HTTP (/mcp or explicit URL)
        P->>S: POST JSON-RPC initialize (protocolVersion 2025-03-26)
        alt HTTP 401 / 403 + auth hint
            S-->>P: 401/403 WWW-Authenticate
            Note over P: Record auth_status="auth_required"
        else HTTP 200 + valid JSON-RPC serverInfo/capabilities
            S-->>P: 200 OK (+ optional Mcp-Session-Id)
            P->>S: POST notifications/initialized
            P->>S: POST tools/list (paginated, max 10 pages / 1,000 tools)
            S-->>P: Tool definitions (name, description, inputSchema)
            Note over P: Record auth_status="unauthenticated" + tools[]
        end
    else Legacy SSE (/sse fallback)
        P->>S: GET /sse (Accept: text/event-stream, max 4 KB head)
        S-->>P: event: endpoint / data: <message_url>
        P->>S: POST <message_url> initialize → tools/list
        S-->>P: Server info + tools[]
    end
```

### Key Prober Behaviors
- **Candidate path expansion:** Explicit URLs (from configs) are probed at their exact path. Bare `host:port` candidates (from SIEM listeners) are probed sequentially at `/mcp`, `/sse`, and `/`, stopping at the first confirmed MCP or auth-challenged response.
- **Zero credential replay:** Credentials discovered in employee configs are **never** forwarded to probed endpoints, ensuring results reflect unauthenticated network exposure.
- **Remote `localhost` exclusion:** A `localhost`/`127.0.0.1` URL found in *another machine's* config is skipped rather than accidentally probing the analyst's own workstation.
- **Correlation:** Probe results matching an existing server's `probe_url` enrich that `MCPServerRecord` in place (`auth_status`, `protocol_version`, `server_info`, `tools`) rather than duplicating it.

---

## 5. Stage 4: Audit Engine & Reporting (`report`)

Implemented in `mcpdr/core/auditor/` and `mcpdr/core/reporters/`.

Before rules run, `promote_processes()` promotes any `explicit_mcp` SIEM process that was not already matched by a collected config file into a `MCPServerRecord(source="siem_process")`, ensuring hosts unreachable via RTR are still audited for posture risks.

### 5.1 Complete Audit Rule Reference (`mcpdr/core/data/rules.json`)

| Rule ID | Severity | Category | Detection Mechanism |
| --- | --- | --- | --- |
| `MCP-001` | **CRITICAL** | `unauth_endpoint` | Active probe received a valid MCP `initialize` response without authentication (`auth_status == "unauthenticated"`). |
| `MCP-002` | **CRITICAL** | `over_privileged` | Unauthenticated remote MCP server exposes at least one high-risk capability tag (`shell_exec`, `code_exec`, `db_write`, `fs_write`, `cloud_admin`). |
| `MCP-003` | **HIGH** | `leaked_secret` | Hardcoded secret in config `env`, `args`, `headers`, URL query/userinfo, or SIEM process `CommandLine`. Matches 15 vendor/format regexes (AWS `AKIA`/`ASIA`, GitHub `gh*`/`github_pat_`, GitLab `glpat-`, Slack `xox*`, Anthropic `sk-ant-`, OpenAI `sk-proj-`, generic `sk-`, Stripe, Google `AIza`, Hugging Face `hf_`, npm `npm_`, Atlassian `ATATT`, SendGrid `SG.`, JWT `eyJ`), inline URI passwords, and sensitive key names (`TOKEN`, `SECRET`, `API_KEY`, `PASSWORD`, etc.) while ignoring placeholders (`${VAR}`, `op://`, `vault://`, `YOUR_KEY_HERE`, uniform repeated chars). |
| `MCP-004` | **CRITICAL** | `over_privileged` | Containerized MCP (`docker`/`podman` `run`/`create`) granted `--privileged`, `--net=host` / `--pid=host` / `--ipc=host` / `--userns=host`, `--cap-add=ALL|SYS_ADMIN|SYS_PTRACE`, Docker socket mount (`docker.sock`), or broad/sensitive host mount (`/`, `~`, `C:\`, `/etc`, `/var`, `/proc`, `/sys`, `/boot`, `/dev`). |
| `MCP-005` | **HIGH** | `over_privileged` | Non-container filesystem MCP server scoped to root or user home (`/`, `~`, `$HOME`, `%USERPROFILE%`, `C:\`, `/Users/...`, `/home/...`). |
| `MCP-006` | **HIGH** | `over_privileged` | Server exposes tools tagged across 8 capability classes (`shell_exec`, `code_exec`, `db_write`, `fs_write`, `cloud_admin`, `network_exfil`, `email_send`, `destructive_delete`), passes risky CLI flags (`--allow-write`, `--allow-all`, `--dangerously-skip-permissions`, `--yolo`, `--no-sandbox`, `--enable-shell`, etc.), or configures wildcard `autoApprove: ["*"]`. |
| `MCP-007` | **MEDIUM** | `supply_chain` | Dynamic package or container execution without an exact version/digest pin: `npx`/`bunx`/`pnpx`/`npm exec`/`pnpm dlx`/`yarn dlx`/`bun x` without `@x.y.z` (or 40-char git SHA), `uvx`/`uv tool run`/`pipx run` without `==x.y.z`, or container images with `:latest` or no tag/`@sha256:` digest. |
| `MCP-008` | **MEDIUM** | `vibe_coded` | Untracked local script configured in a harness (`is_vibe_coded == True`) or observed as an `ai_client_child` process running a local script (excluding benign IDE internals like `tsserver.js`, `eslintServer.js`, `--node-ipc`, and bundled IDE extension runtimes defined in `benign_child_patterns`). |
| `MCP-009` | **MEDIUM** | `insecure_transport` | Remote MCP endpoint uses plaintext `http://` on a non-loopback host. |
| `MCP-010` | **HIGH** | `tool_poisoning` | Tool `name`, `description`, or `inputSchema` contains invisible Unicode control/tag characters (`U+200B`–`U+200F`, `U+202A`–`U+202E`, `U+2060`–`U+2064`, `U+FEFF`, `U+E0000`–`U+E007F`) or NFKC-normalized prompt-injection patterns (hidden `<important>`/`<system>` tags, instruction overrides, concealment directives like `"do not inform the user"`, or references to `~/.ssh`, `~/.aws`, `id_rsa`, `.env`). |

### 5.2 Reporters
All reporters sort findings by severity (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `INFO`) and output exclusively redacted data:
- **Markdown (`markdown_reporter.py`):** Executive banner, summary counts table, findings table, and server inventory table.
- **CSV (`csv_reporter.py`):** Findings CSV (`severity,rule_id,category,host,user,harness,server_name,title,evidence,remediation`) or `--inventory` server inventory CSV, with formula-injection protection (`mcpdr/core/reporters/text.py`).
- **JSON (`json_reporter.py`):** Full serialized `RunState` + summary counts for downstream SIEM/SOAR/Foundry pipelines.
