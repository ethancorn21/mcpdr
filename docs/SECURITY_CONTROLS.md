# Security Controls & Guardrails

This document provides an auditable summary of the preventive controls built into MCPDR for internal security review, change approval, ThreatLocker / application-control allowlisting, and GRC assessment.

---

## 1. Control Matrix Summary

| Control Area | Guarantee | Enforcement Mechanism | Code Reference |
| --- | --- | --- | --- |
| **Read-Only RTR** | Only `ls` and `cat` can ever be sent via Falcon RTR | Hardcoded allowlist `READ_ONLY_COMMANDS = frozenset(("ls", "cat"))`; refuses all other commands before HTTP dispatch | `mcpdr/connectors/crowdstrike.py:33,282-286` |
| **RTR Path Sanitization** | Blocks shell metacharacters & injection in RTR commands | `_SAFE_USER` and `_SAFE_PATH` regex validation rejecting quotes, backticks, `;`, `&`, `\|`, `<`, `>`, `*`, `?`, CR/LF | `mcpdr/connectors/crowdstrike.py:39-40,285-286` |
| **No Offline Queueing** | Never leaves pending RTR jobs on offline hosts | `queue_offline: False` on session initialization | `mcpdr/connectors/crowdstrike.py:274` |
| **Read-Only Probing** | Physically incapable of calling MCP tools | `ALLOWED_METHODS = frozenset(("initialize", "notifications/initialized", "tools/list"))` | `mcpdr/core/prober.py:27` |
| **SSRF / Metadata Block** | Cloud metadata & link-local IPs always blocked | Hard-blocks `169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, link-local, multicast, unspecified IPs in all scopes | `mcpdr/core/prober.py:35-37,87-98` |
| **Private Scope Default** | Probes cannot hit the public internet unless opted in | `ScopePolicy(scope="private")` permits only RFC1918, CGNAT (`100.64.0.0/10`), and loopback unless `--include-public` is explicitly passed | `mcpdr/core/prober.py:84-111` |
| **No Credential Replay** | Employee tokens are never sent during active probing | `probe_safe_url()` strips sensitive query params and drops URLs with opaque token path segments; config headers are never sent | `mcpdr/core/redaction.py:134-156` |
| **SIEM Transport Security** | SIEM credentials cannot be leaked over HTTP or redirects | `secure_base_url()` rejects non-loopback `http://`; `_NoRedirect` disables HTTP redirects; TLS cert verification always enabled for SIEMs | `mcpdr/connectors/base.py:56-67,82` |
| **Zero Secret Persistence** | Raw employee secrets never hit disk or logs | In-memory detection (`field(repr=False)`), mandatory `RunState` ingress redaction, `redact_text()` on error messages/warnings | `mcpdr/core/redaction.py`, `mcpdr/core/auditor/secrets.py:47,59` |
| **Private File Writes** | Saved state and reports are owner-readable only | Atomic write via `tempfile.mkstemp()` (mode `0600`) + `os.replace()` | `mcpdr/cli/files.py:10-19` |
| **Zero External Deps** | Zero third-party PyPI supply-chain exposure | `dependencies = []` in `pyproject.toml`; pure Python 3.11+ stdlib | `pyproject.toml:25` |

---

## 2. Operational & Blast-Radius Limits

MCPDR enforces hard caps to avoid saturating corporate networks, SIEM APIs, or Falcon RTR queues:

### Active Prober Limits (`mcpdr/core/prober.py`)
| Control | Default | Hard Cap / Behavior |
| --- | --- | --- |
| Global request rate (`--rate`) | `5.0` req/s | Thread-safe `TokenBucket` shared across all workers (`0 < rate < 10_000`) |
| Concurrent workers (`--workers`) | `5` | Bounded `ThreadPoolExecutor` |
| Per-request timeout (`--timeout`) | `4.0` s | Applies to socket connect and read |
| Max HTTP body size | `1 MB` (`1_048_576` B) | Truncates/aborts oversized non-MCP streams |
| Max SSE head read | `4 KB` (`4_096` B) | Prevents hanging on infinite SSE streams |
| Tool list pagination | `10` pages / `1,000` tools | Stops runaway or malicious `tools/list` cursors |
| Tool description cap | `16 KB` (`16_384` chars) | Bounds memory and regex scan time |

### SIEM & RTR Limits (`mcpdr/connectors/base.py`, `crowdstrike.py`)
| Control | Value | Purpose |
| --- | --- | --- |
| SIEM HTTP timeout | `60` s | Bounds stalled API requests |
| SIEM retry policy | Max `3` retries on `429/502/503/504` | Exponential backoff (`0.5s`–`8s`), honors `Retry-After` capped at `30s` |
| SIEM max response size | `64 MB` (`MAX_RESPONSE_BYTES`) | Prevents memory exhaustion |
| NGSIEM query poll timeout | `120` s | Cancels/cleans up job via `DELETE` in `finally` |
| Falcon Hosts batch size | `500` IDs/request | Complies with Falcon Devices API batch limits |
| RTR shortlisted hosts (`--max-hosts`) | `25` hosts | Prevents accidental fleet-wide RTR storms |
| RTR users per host | `20` (`MAX_USERS_PER_HOST`) | Bounds multi-user server/VDI sessions |
| RTR consecutive read failure cap | `5` (`MAX_READ_FAILURES`) | Aborts broken/throttled host sessions early |
| RTR per-command / per-host timeout | `30` s / `180` s | Always calls `DELETE /real-time-response/entities/sessions/v1` in `finally` |

---

## 3. Secret Hygiene & Redaction Architecture

Because MCPDR inspects employee configuration files that frequently contain live production tokens, secret hygiene is enforced at four independent layers:

1. **Non-Repr Transient Containers:** `ExtractedSecretCandidate.value` and `SecretHit.raw` are declared with `field(repr=False)`, preventing accidental exposure in tracebacks or debug output.
2. **Ingress Redaction on `RunState`:** Every mutator (`add_process`, `add_endpoint`, `add_server`, `add_finding`) redacts command lines, URLs, args, and metadata before storing them in memory or serializing `run.json`. Only env var *names* (`env_keys`) are ever stored—never raw env values.
3. **Strict Masking Policy (`mcpdr/core/redaction.py`):**
   - Values with a recognized token prefix (`ghp_`, `AKIA`, `sk-proj-`, etc.) and length ≥ 16 mask to `<prefix>****<last4>` (e.g., `ghp_****9a2f`).
   - Generic secrets of length ≥ 20 with safe alphanumeric edges mask to `<first4>****<last4>`.
   - All shorter secrets mask completely to `***REDACTED***`.
   - High-entropy opaque strings (≥ 32 chars, mixed case + digits, Shannon entropy ≥ 4.0), URI passwords, Bearer/Basic tokens, sensitive flags, and sensitive URL parameters are automatically scrubbed by `redact_text()`.
4. **Error & Log Scrubbing:** HTTP error bodies from SIEM APIs (`HttpResponse.require`) and CLI warnings/errors pass through `redact_text()` before printing to `stderr`.

---

## 4. Credential Storage & Endpoint Execution Footprint

### Analyst Workstation Footprint (ThreatLocker / EDR Review)
MCPDR contains **zero** shell scripts (`.sh`/`.ps1`), zero `os.system` calls, zero `eval`/`exec` calls, and zero `shell=True` subprocess calls.

The **only** OS-level bindings in the entire repository live in `mcpdr/core/credentials.py`:

| Analyst OS | Storage Backend | Mechanism | Subprocess Spawned? |
| --- | --- | --- | --- |
| **Windows** | Windows Credential Manager | Direct Win32 `advapi32.dll` (`CredWriteW`, `CredReadW`, `CredDeleteW`, `CredFree`) via `ctypes` (`CRED_TYPE_GENERIC`, target `mcpdr:<key>`) | **None** |
| **macOS** | macOS Login Keychain | `/usr/bin/security` invoked with `shell=False`; secret hex-encoded and passed over `stdin` (never in argv/`ps`) | `/usr/bin/security` only |
| **Linux (desktop)** | Secret Service (GNOME Keyring / KWallet) | `secret-tool` invoked with `shell=False`; secret piped via `stdin` | `secret-tool` only |
| **Any / Headless / CI** | Environment variables (`MCPDR_*`) | Read from `os.environ` (takes precedence over OS stores); never writes secrets to disk | **None** |

### TLS Certificate Verification Policy
- **SIEM / EDR APIs (`mcpdr/connectors/base.py`):** Always uses Python's default verified TLS context (`urllib.request`). Plaintext `http://` is rejected unless pointing to loopback (`127.0.0.1`/`localhost`) for local testing.
- **Active MCP Prober (`mcpdr/core/prober.py`):** Accepts self-signed TLS certificates on internal endpoints because developer VMs and internal containers commonly use self-signed certs and **no credentials or sensitive data are sent** in probe requests.

---

## 5. Least-Privilege SIEM API Permissions

| SIEM | Required Scopes / Roles | Why Needed |
| --- | --- | --- |
| **CrowdStrike Falcon** | `NGSIEM: READ` + `NGSIEM: WRITE`<br/>`Hosts: READ`<br/>*(Optional)* `Real time response: READ` + `Real time response: WRITE` | CrowdStrike's NGSIEM API requires `WRITE` solely to create an async search job (`POST .../queryjobs`); no log data is altered. `Hosts: READ` resolves AIDs to OS platform/hostname. Standard RTR `READ + WRITE` (not RTR Admin) is needed only to open a session and run built-in read-only `ls`/`cat` commands (`--skip-rtr` avoids RTR entirely). |
| **Microsoft Sentinel / Defender** | `Log Analytics Reader` on target workspace (App Registration client credentials) | Read-only KQL queries against Defender/DNS tables; no endpoint live-response calls in v0.1. |
| **Splunk** | `search` capability + read access to CIM data models (`Endpoint`, `Network_Traffic`, `Network_Resolution`) | Read-only SPL search jobs via REST API. |
| **Google SecOps (Chronicle)** | `Chronicle API Viewer` | Read-only UDM searches via short-lived OAuth bearer token. |
| **Elastic** | `read` and `view_index_metadata` on `logs-endpoint.events.*` | Read-only ES\|QL queries via API key. |
