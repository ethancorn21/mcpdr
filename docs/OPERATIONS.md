# Operations, CLI Reference & Extensibility

Complete reference for operating, configuring, testing, and extending MCPDR.

---

## 1. CLI Command Reference

MCPDR prints its ASCII banner and operational status logs to **`stderr`** and structured report/query data to **`stdout`**, making it safe to pipe CSV or JSON output directly into other tools. Pass `--no-banner` (or set `NO_COLOR=1`) to suppress banner or ANSI color output.

### Commands Overview

| Command | Purpose | Touches SIEM | Touches Endpoints | Touches Network Ports |
| --- | --- | --- | --- | --- |
| `mcpdr setup` | Interactive SIEM setup, OS credential store, auth test | Auth test only | No | No |
| `mcpdr scout` | Run SIEM queries and save shortlisted state (`run.json`) | Yes | No | No |
| `mcpdr collect` | Pull MCP configs via Falcon RTR or locally (`--local`) | If RTR | Shortlisted hosts / local | No |
| `mcpdr probe` | Run read-only MCP handshake against candidate endpoints | No | No | Shortlisted endpoints |
| `mcpdr report` | Run audit engine on `run.json` and render report | No | No | No |
| `mcpdr scan` | End-to-end funnel (`scout` → `collect` → `probe` → `report`) | Yes | Unless `--skip-rtr` | Unless `--skip-probe` |
| `mcpdr demo` | Full local end-to-end run against in-process mock Falcon + 4 real local test servers | Local mock only | Local fixtures only | Loopback only |
| `mcpdr harnesses` | List all supported AI clients, process names, and OS config paths | No | No | No |
| `mcpdr queries` | Print exact SIEM queries generated from `harnesses.json` | No | No | No |

### Key Flags by Command

#### `mcpdr scout`
```bash
mcpdr scout [--days 7] [--siem crowdstrike|sentinel|splunk|chronicle|elastic] \
            [--mock-url URL] [--state run.json]
```
- `--days`: Lookback window in days (default from `config.json`, fallback `7`).
- `--siem`: Override the configured default SIEM.
- `--mock-url`: Point CrowdStrike connector at a loopback mock server (non-loopback URLs rejected).
- `--state` / `--state-file`: Output `RunState` file path (default `run.json`, written `0600`).

#### `mcpdr collect`
```bash
mcpdr collect (--from-state run.json | --host HOSTNAME | --local) \
              [--max-hosts 25] [--state run.json] [--siem NAME] [--mock-url URL]
```
- `--from-state`: Collect configs from the top `--max-hosts` shortlisted hosts in a `run.json` file.
- `--host`: Look up a single host by exact hostname in Falcon and collect its configs.
- `--local`: Audit the current workstation directly without SIEM/RTR credentials.

#### `mcpdr probe`
```bash
mcpdr probe (--from-state run.json | --targets targets.txt) \
            [--rate 5] [--timeout 4] [--workers 5] \
            [--allow-private-only | --include-public] [--state run.json]
```
- `--targets`: Plaintext file with one URL (`https://host:port/mcp`) or `host:port` per line (`#` comments ignored).
- `--allow-private-only` *(default)* vs. `--include-public`: Controls whether probes may target public IPs (cloud metadata IPs remain blocked in both modes).

#### `mcpdr report`
```bash
mcpdr report [--state run.json] [--format md|csv|json] [--inventory] [-o PATH]
```
- `--inventory`: With `--format csv`, outputs the MCP server inventory table instead of findings.
- `-o` / `--output`: Writes report atomically with `0600` permissions instead of printing to `stdout`.

#### `mcpdr scan`
Combines all flags from `scout`, `collect`, `probe`, and `report`, plus:
- `--skip-rtr`: Skip Stage 2 endpoint config collection (SIEM + Probe only).
- `--skip-probe`: Skip Stage 3 active probing (SIEM + Collect only).

### Exit Codes
| Code | Meaning |
| --- | --- |
| `0` | Success (including `--help`, `--version`, or clean `BrokenPipeError`) |
| `1` | Runtime error (`ConnectorError`, `StageFailed`, `SchemaError`, `ConfigError`, `CredentialError`, `OSError`) |
| `2` | CLI usage / argument validation error |
| `130` | Interrupted by user (`Ctrl+C`) |

---

## 2. Configuration & Environment Variables

### Non-Secret Config (`config.json`)
Located at `%APPDATA%\mcpdr\config.json` (Windows) or `~/.config/mcpdr/config.json` (macOS/Linux), overridable via `MCPDR_CONFIG`.

```json
{
  "siem": "crowdstrike",
  "crowdstrike": {
    "base_url": "https://api.crowdstrike.com",
    "repository": "search-all",
    "rtr_enabled": true
  },
  "sentinel": {
    "tenant_id": "",
    "workspace_id": ""
  },
  "splunk": {
    "base_url": ""
  },
  "chronicle": {
    "project": "",
    "region": "us",
    "instance": ""
  },
  "elastic": {
    "base_url": ""
  },
  "probe": {
    "rate_limit_rps": 5.0,
    "timeout_seconds": 4.0,
    "max_workers": 5
  },
  "default_lookback_days": 7
}
```

### Environment Variables
Environment variables always take precedence over OS credential stores:

| Variable | Purpose |
| --- | --- |
| `MCPDR_CS_CLIENT_ID` / `MCPDR_CS_CLIENT_SECRET` | CrowdStrike Falcon OAuth2 API client credentials |
| `MCPDR_SENTINEL_CLIENT_ID` / `MCPDR_SENTINEL_CLIENT_SECRET` | Microsoft Entra ID app credentials for Log Analytics |
| `MCPDR_SPLUNK_TOKEN` | Splunk bearer token |
| `MCPDR_CHRONICLE_TOKEN` | Google SecOps (Chronicle) OAuth bearer token |
| `MCPDR_ELASTIC_API_KEY` | Elasticsearch API key |
| `MCPDR_CONFIG` | Override path to `config.json` |
| `NO_COLOR` | Disable ANSI colors in the CLI banner |

---

## 3. Extending MCPDR

### Adding a New AI Client / Harness
Edit `mcpdr/core/data/harnesses.json` and append an entry:
```json
{
  "id": "example_ide",
  "display_name": "Example IDE",
  "process_names": ["example-ide", "example-ide.exe"],
  "format": "json",
  "servers_keys": ["mcpServers"],
  "config_paths": {
    "windows": ["~\\AppData\\Roaming\\ExampleIDE\\mcp.json"],
    "macos": ["~/Library/Application Support/ExampleIDE/mcp.json"],
    "linux": ["~/.config/ExampleIDE/mcp.json"]
  }
}
```
All five SIEM query packs, Falcon RTR collection, and `--local` collection pick up the new client automatically.

### Tuning Detection Rules
Edit `mcpdr/core/data/rules.json` to add or refine:
- `secret_patterns` (new vendor token prefixes/regexes)
- `tool_risk_patterns` & `high_risk_tags`
- `risky_flags` (CLI flags indicating unrestricted execution)
- `poisoning_patterns` (hidden prompt-injection indicators)
- `benign_child_patterns` (suppress noisy IDE helper processes in `MCP-008`)

### Adding a New SIEM Connector
1. Subclass `QueryConnector` in `mcpdr/connectors/<vendor>.py`.
2. Define `fields` mapping vendor column names to normalized MCPDR keys (`processes`, `listeners`, `dns`).
3. Implement `test_connection()`, `build_queries(days, harness_processes)`, and `run_query(kind, query, days)`.
4. Optionally implement `EndpointCollector` if the platform supports read-only file retrieval.
5. Register the connector in `mcpdr/connectors/__init__.py`.

### Porting `mcpdr/core/` to CrowdStrike Foundry
`mcpdr/core/` has zero imports from `mcpdr/cli/` or `argparse` (verified by `tests/test_architecture.py`). To wrap MCPDR inside a CrowdStrike Foundry Python function or Fusion workflow:
- Import `RunState`, `ingest_processes`, `ingest_config`, `Prober`, `run_audit`, and reporters directly from `mcpdr.core.*`.
- Supply NGSIEM/RTR payloads from Foundry's native workflow steps or Falcon SDK instead of `mcpdr/cli/`.

---

## 4. Verification, Testing & Known Limits

### Local Zero-Subscription Verification
```bash
# Run full 227-test suite (pure stdlib, ~30s, zero network outside loopback)
python3 -m unittest discover -s tests -v

# Run end-to-end interactive demo (mock Falcon + 4 real local MCP/non-MCP servers)
python3 -m mcpdr demo --format md

# Inspect exact queries before running in a live SIEM
python3 -m mcpdr queries --siem crowdstrike
```

### Known v0.1 Scope & Limits
- **Live SIEM validation:** All five SIEM query packs are verified against local mocks and unit tests; validate field names in your live tenant with `mcpdr queries --siem <name>` before automating scheduled scans.
- **User-level configs only:** `collect` targets standard user-home config paths in `harnesses.json`; project-level configs inside git repositories (e.g., `<repo>/.cursor/mcp.json`) are not walked in v0.1.
- **Direct parent-child process trees:** SIEM `ai_client_child` detection matches AI clients spawning runtimes directly; servers launched through an intermediate shell (`sh -c` / `cmd /c`) are caught by `explicit_mcp` command-line signatures and by config collection.
- **No container daemon inspection:** `collect` uses built-in RTR `ls`/`cat` only and does not run `docker ps`/`docker inspect` on remote hosts (network-exposed container MCPs are still discovered via SIEM `listeners` + Stage 3 `probe`).
