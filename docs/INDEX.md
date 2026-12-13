# MCPDR Project Documentation

**MCPDR** (*MCP Detection & Response*) is a zero-dependency, read-only Python 3.11+ CLI and pure-Python core library for **fleet-wide shadow Model Context Protocol (MCP) discovery and security auditing**.

This documentation directory describes **how MCPDR works internally**, the **security controls and operational guardrails** enforced in code, and the **operator controls** (CLI flags, configuration, credentials, and permissions) required to review and run it safely in production.

---

## Document Map

| Document | Audience | Contents |
| --- | --- | --- |
| [MECHANISMS.md](./MECHANISMS.md) | Security engineers, SOC analysts, maintainers | Detailed technical mechanisms of action for all four funnel stages (`scout`, `collect`, `probe`, `audit/report`), SIEM query architecture, RTR file collection, config parsers, HTTP/SSE protocol probing, and all 10 audit rules (`MCP-001`–`MCP-010`). |
| [SECURITY_CONTROLS.md](./SECURITY_CONTROLS.md) | GRC, SecOps leadership, ThreatLocker / EDR admins | Hard-coded read-only allowlists, SSRF & network scope controls, rate limits and blast-radius caps, secret hygiene and in-memory redaction, OS credential storage, endpoint footprint, and least-privilege SIEM permission justifications. |
| [OPERATIONS.md](./OPERATIONS.md) | Operators, SOC teams, contributors | Complete CLI reference (all commands, flags, defaults, exit codes), `config.json` schema, environment variables, extending harnesses/rules/SIEMs, Foundry portability, and local test/demo verification. |

---

## Architecture & Trust Boundaries

```mermaid
flowchart LR
    subgraph Analyst["Analyst Workstation / Runner"]
        CLI["mcpdr CLI<br/>(Pure Python 3.11+ stdlib)"]
        Creds["OS Credential Store<br/>(Win32 CredMgr / Keychain / secret-tool / Env)"]
        State["RunState (run.json)<br/>0600, Secrets Redacted"]
        CLI <--> Creds
        CLI <--> State
    end

    subgraph SIEM["SIEM / EDR Cloud API (HTTPS Verified)"]
        Query["Stage 1: Scout<br/>Read-Only Log Queries"]
        RTR["Stage 2: Collect (Falcon)<br/>Built-In ls & cat Only"]
    end

    subgraph Fleet["Corporate Endpoints & Internal VMs"]
        Hosts["Laptops / Servers<br/>(Falcon Sensor, No Shell Spawned)"]
        Endpoints["Shortlisted Internal MCP Ports<br/>(Private/Loopback Scope Default)"]
    end

    CLI -->|"HTTPS + Bearer/API Key<br/>(No Redirects)"| Query
    CLI -->|"HTTPS + OAuth2<br/>(ls/cat Allowlist)"| RTR
    RTR -.->|"Sensor-Native Read"| Hosts
    CLI -->|"Stage 3: Rate-Limited<br/>initialize + tools/list Only"| Endpoints
```

### What Runs Where

| Component | Where It Executes | Network / OS Footprint |
| --- | --- | --- |
| Core engine (`mcpdr/core/`) | Analyst workstation (or future Foundry worker) | Pure Python stdlib; zero third-party packages; zero child shells on Windows. |
| SIEM scouting (`scout`) | Remote SIEM API over HTTPS | Async/sync read queries over existing telemetry; zero endpoint or LAN traffic. |
| Endpoint collection (`collect`) | Falcon RTR API → Falcon sensor (or `--local` on current machine) | Built-in sensor `ls` and `cat` commands only; **no bash, cmd.exe, PowerShell, or uploaded scripts**. |
| Active probing (`probe`) | Analyst workstation → shortlisted internal `host:port`/URLs | Rate-limited (default 5 req/s) read-only JSON-RPC `initialize` + `tools/list`; never `tools/call`. |
| Auditing & reporting (`report`) | Analyst workstation (local memory) | Zero network traffic; outputs redacted Markdown, CSV, or JSON (`0600` when saved to disk). |
