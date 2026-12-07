from __future__ import annotations

import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .fixture_data import FIXTURES, PROCESS_DB_PASSWORD, PROCESS_TOKEN

CLIENT_ID = "demo-client-id"
CLIENT_SECRET = "demo-client-secret"
STATIC_TOKEN = "demo-static-token"

WINDOWS_AID = "a1" * 16
MAC_AID = "b2" * 16
LINUX_AID = "c3" * 16

DEVICES = [
    {"device_id": WINDOWS_AID, "hostname": "FIN-WIN-07", "platform_name": "Windows", "local_ip": "127.0.0.1"},
    {"device_id": MAC_AID, "hostname": "DESIGN-MBP-12", "platform_name": "Mac", "local_ip": "127.0.0.1"},
    {"device_id": LINUX_AID, "hostname": "dev-vm-03", "platform_name": "Linux", "local_ip": "127.0.0.1"},
]

HOSTNAMES = {device["device_id"]: device["hostname"] for device in DEVICES}

PROCESS_EVENTS = [
    {
        "aid": WINDOWS_AID,
        "ComputerName": "FIN-WIN-07",
        "UserName": "jsmith",
        "ParentBaseFileName": "claude.exe",
        "ImageFileName": "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd /c npx -y @modelcontextprotocol/server-github@2025.4.8",
        "MatchReason": "explicit_mcp",
        "Executions": "14",
        "FirstSeen": "1780300800000",
        "LastSeen": "1780819200000",
    },
    {
        "aid": WINDOWS_AID,
        "ComputerName": "FIN-WIN-07",
        "UserName": "jsmith",
        "ParentBaseFileName": "powershell.exe",
        "ImageFileName": "\\Device\\HarddiskVolume3\\Python312\\python.exe",
        "CommandLine": f"python -m ledger_mcp_server --dsn postgresql://ledger:{PROCESS_DB_PASSWORD}@db.corp.example/gl",
        "MatchReason": "explicit_mcp",
        "Executions": "2",
        "FirstSeen": "1780732800000",
        "LastSeen": "1780732900000",
    },
    {
        "aid": MAC_AID,
        "ComputerName": "DESIGN-MBP-12",
        "UserName": "alice",
        "ParentBaseFileName": "Cursor Helper (Plugin)",
        "ImageFileName": "/usr/bin/python3",
        "CommandLine": "python /Users/alice/dev/my_jira_mcp.py",
        "MatchReason": "explicit_mcp",
        "Executions": "31",
        "FirstSeen": "1780300800000",
        "LastSeen": "1780819200000",
    },
    {
        "aid": MAC_AID,
        "ComputerName": "DESIGN-MBP-12",
        "UserName": "alice",
        "ParentBaseFileName": "Code Helper (Plugin)",
        "ImageFileName": "/usr/local/bin/node",
        "CommandLine": "node /Users/alice/.vscode/extensions/ms-python.vscode-pylance/dist/server.bundle.js --node-ipc",
        "MatchReason": "ai_client_child",
        "Executions": "88",
        "FirstSeen": "1780300800000",
        "LastSeen": "1780819200000",
    },
    {
        "aid": LINUX_AID,
        "ComputerName": "dev-vm-03",
        "UserName": "dev",
        "ParentBaseFileName": "codex",
        "ImageFileName": "/usr/bin/python3.12",
        "CommandLine": f"python3 /home/dev/experiments/k8s_helper.py --api-token {PROCESS_TOKEN}",
        "MatchReason": "ai_client_child",
        "Executions": "6",
        "FirstSeen": "1780560000000",
        "LastSeen": "1780819200000",
    },
]

DNS_EVENTS = [
    {"aid": MAC_AID, "ComputerName": "DESIGN-MBP-12", "DomainName": "mcp.saas.example", "Executions": "9"},
]


def listener_events(ports: list[int]) -> list[dict[str, Any]]:
    hosts = [LINUX_AID, MAC_AID, WINDOWS_AID, LINUX_AID]
    return [
        {
            "aid": aid,
            "ComputerName": HOSTNAMES[aid],
            "UserName": "",
            "ImageFileName": "/usr/bin/node",
            "CommandLine": f"node server.js --port {port}",
            "ListenAddress": "0.0.0.0" if index % 2 == 0 else "::",
            "LocalPort": str(port),
            "Executions": "1",
        }
        for index, (aid, port) in enumerate(zip(hosts, ports))
    ]


def query_kind(query: str) -> str:
    lowered = query.lower()
    if any(word in lowered for word in ("dnsrequest", "dnsevents", "network_resolution", "network_dns", "dns.question")):
        return "dns"
    if any(
        word in lowered
        for word in ("networklistenip", "devicenetworkevents", "network_traffic", "network_connection", "listenport")
    ):
        return "listeners"
    return "processes"


def fixture_path(path: str) -> Path | None:
    normalized = re.sub(r"^[A-Za-z]:", "", path).replace("\\", "/").lstrip("/")
    root = {"Users": "macos", "home": "linux"}.get(normalized.split("/")[0])
    if re.match(r"[A-Za-z]:", path):
        root = "windows"
    if root is None:
        return None
    base = (FIXTURES / root).resolve()
    target = (base / normalized).resolve()
    return target if target.is_relative_to(base) else None


def windows_listing(names: list[str]) -> str:
    rows = ["Directory listing for C:\\Users -", "", f"{'Name':<40} {'Type':<12} Size (bytes)    Last Modified (UTC)"]
    rows += [f"{name:<40} <Directory>  --              1/6/2026 9:12:44 AM" for name in names]
    rows.append(f"{'desktop.ini':<40} .ini         174             1/6/2026 9:12:44 AM")
    return "\n".join(rows)


def unix_listing(names: list[str]) -> str:
    rows = ["total 0", "drwxr-xr-x 4 root root 4096 Jan 6 09:12 ."]
    rows += [f"drwxr-x--- 9 user user 4096 Jan 6 09:12 {name}" for name in names]
    rows.append("-rw-r--r-- 1 root root 0 Jan 6 09:12 .localized")
    return "\n".join(rows)


class MockSIEM(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, listener_ports: list[int] | None = None) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.listener_ports = listener_ports or []
        self.requests: list[tuple[str, str]] = []
        self.rtr_commands: list[tuple[str, str]] = []
        self.queries: list[str] = []
        self.jobs: dict[str, dict[str, Any]] = {}
        self.deleted_jobs: list[str] = []
        self.closed_sessions: list[str] = []
        self.tokens_issued = 0
        self.valid_tokens: set[str] = set()
        self.offline_hosts: set[str] = set()
        self.stuck_jobs = False
        self.fail_next: list[int] = []
        self.lock = threading.Lock()
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def events(self, query: str) -> list[dict[str, Any]]:
        kind = query_kind(query)
        if kind == "dns":
            return DNS_EVENTS
        return listener_events(self.listener_ports) if kind == "listeners" else PROCESS_EVENTS

    def new_job(self, query: str) -> str:
        with self.lock:
            job_id = f"job-{len(self.jobs) + 1}"
            self.jobs[job_id] = {"query": query, "polls": 0}
            self.queries.append(query)
        return job_id

    def poll(self, job_id: str) -> bool:
        with self.lock:
            self.jobs[job_id]["polls"] += 1
            return self.jobs[job_id]["polls"] >= 2 and not self.stuck_jobs

    def __enter__(self) -> MockSIEM:
        return self

    def __exit__(self, *_: object) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=5)


class _Handler(BaseHTTPRequestHandler):
    server: MockSIEM

    def log_message(self, *_: Any) -> None:
        return None

    def send(self, status: int, payload: Any = None, headers: dict[str, str] | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        parts = urllib.parse.urlsplit(self.path)
        self.path_only = parts.path
        self.params = {key: values[0] for key, values in urllib.parse.parse_qs(parts.query).items()}
        is_json = "json" in (self.headers.get("Content-Type") or "")
        self.json: dict[str, Any] = json.loads(raw) if is_json and raw else {}
        self.form = {} if is_json else {key: values[0] for key, values in urllib.parse.parse_qs(raw).items()}
        self.server.requests.append((self.command, self.path_only))
        if self.server.fail_next:
            self.send(self.server.fail_next.pop(0), {"errors": [{"message": "injected"}]}, {"Retry-After": "0"})
            return
        if self.path_only.endswith("/oauth2/token") or self.path_only.endswith("/oauth2/v2.0/token"):
            self.token()
            return
        scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
        if token not in self.server.valid_tokens | {STATIC_TOKEN}:
            self.send(401, {"errors": [{"message": "access denied"}]})
            return
        for pattern, method, action in ROUTES:
            match = re.fullmatch(pattern, self.path_only)
            if match and method == self.command:
                action(self, *match.groups())
                return
        self.send(404, {"errors": [{"message": f"no route {self.command} {self.path_only}"}]})

    do_GET = dispatch
    do_POST = dispatch
    do_DELETE = dispatch

    def token(self) -> None:
        if (self.form.get("client_id"), self.form.get("client_secret")) != (CLIENT_ID, CLIENT_SECRET):
            self.send(403, {"errors": [{"message": "access denied, invalid client"}]})
            return
        self.server.tokens_issued += 1
        token = f"mock-token-{self.server.tokens_issued}"
        self.server.valid_tokens.add(token)
        self.send(201, {"access_token": token, "expires_in": 1799, "token_type": "bearer"})

    def falcon_job_create(self, _repository: str) -> None:
        self.send(200, {"id": self.server.new_job(self.json["queryString"])})

    def falcon_job_poll(self, _repository: str, job_id: str) -> None:
        done = self.server.poll(job_id)
        events = self.server.events(self.server.jobs[job_id]["query"]) if done else []
        self.send(200, {"done": done, "cancelled": False, "events": events})

    def falcon_job_delete(self, _repository: str, job_id: str) -> None:
        self.server.deleted_jobs.append(job_id)
        self.send(204)

    def devices(self) -> None:
        wanted = set(self.json.get("ids", []))
        self.send(200, {"resources": [device for device in DEVICES if device["device_id"] in wanted]})

    def device_search(self) -> None:
        match = re.fullmatch(r"hostname:'([^']+)'", self.params.get("filter", ""))
        name = match.group(1) if match else ""
        self.send(200, {"resources": [item["device_id"] for item in DEVICES if item["hostname"] == name]})

    def rtr_init(self) -> None:
        resources = {}
        for aid in self.json["host_ids"]:
            offline = aid in self.server.offline_hosts
            resources[aid] = {"session_id": "" if offline else f"session-{aid}", "complete": not offline}
        self.send(201, {"batch_id": "batch-1", "resources": resources})

    def rtr_command(self) -> None:
        command, text = self.json["base_command"], self.json["command_string"]
        self.server.rtr_commands.append((command, text))
        if command not in ("ls", "cat"):
            self.send(403, {"errors": [{"message": "read-only session"}]})
            return
        match = re.fullmatch(rf'{command} "([^"]+)"', text)
        path = fixture_path(match.group(1)) if match else None
        stdout = ""
        if command == "cat" and path and path.is_file():
            stdout = path.read_text(encoding="utf-8")
        elif command == "ls" and path and path.is_dir():
            names = sorted(child.name for child in path.iterdir() if child.is_dir())
            stdout = windows_listing(names) if match.group(1).startswith("C:") else unix_listing(names)
        stderr = "" if stdout else "Check your filename. Could not find file."
        resources = {aid: {"stdout": stdout, "stderr": stderr, "complete": True} for aid in self.json["optional_hosts"]}
        self.send(201, {"combined": {"resources": resources}})

    def rtr_close(self) -> None:
        self.server.closed_sessions.append(self.params.get("session_id", ""))
        self.send(204)

    def splunk_context(self) -> None:
        self.send(200, {"entry": [{"content": {"username": "demo"}}]})

    def splunk_create(self) -> None:
        self.send(201, {"sid": self.server.new_job(self.form["search"])})

    def splunk_poll(self, job_id: str) -> None:
        done = self.server.poll(job_id)
        self.send(200, {"entry": [{"content": {"isDone": done, "dispatchState": "DONE" if done else "RUNNING"}}]})

    def splunk_results(self, job_id: str) -> None:
        kind = query_kind(self.server.jobs[job_id]["query"])
        events = self.server.events(self.server.jobs[job_id]["query"])
        rows = {
            "processes": lambda event: {
                "dest": event["ComputerName"],
                "user": event["UserName"],
                "parent_process_name": event["ParentBaseFileName"],
                "process_name": re.split(r"[/\\]", event["ImageFileName"])[-1],
                "process": event["CommandLine"],
                "MatchReason": event["MatchReason"],
                "Executions": event["Executions"],
            },
            "listeners": lambda event: {
                "dest": event["ComputerName"],
                "dest_ip": "10.1.2.3",
                "dest_port": event["LocalPort"],
                "app": "node",
            },
            "dns": lambda event: {"src": event["ComputerName"], "query": event["DomainName"]},
        }[kind]
        self.send(200, {"results": [rows(event) for event in events]})

    def splunk_delete(self, job_id: str) -> None:
        self.server.deleted_jobs.append(job_id)
        self.send(200, {})

    def sentinel_query(self, _workspace: str) -> None:
        query = self.json["query"]
        self.server.queries.append(query)
        kind = query_kind(query)
        columns = {
            "processes": (
                "DeviceId DeviceName AccountName InitiatingProcessFileName FileName ProcessCommandLine MatchReason "
                "Executions FirstSeen LastSeen OSPlatform"
            ).split(),
            "listeners": "DeviceId DeviceName InitiatingProcessFileName InitiatingProcessCommandLine LocalIP LocalPort".split(),
            "dns": "Computer ClientIP Name".split(),
        }[kind]
        rows = []
        if query.startswith("print"):
            columns, rows = ["ok"], [[1]]
        else:
            for event in self.server.events(query):
                rows.append(
                    {
                        "processes": lambda: [
                            event["aid"],
                            event["ComputerName"],
                            event["UserName"],
                            event["ParentBaseFileName"],
                            event["ImageFileName"],
                            event["CommandLine"],
                            event["MatchReason"],
                            int(event["Executions"]),
                            "2026-12-01T00:00:00Z",
                            "2026-12-02T00:00:00Z",
                            "Windows11",
                        ],
                        "listeners": lambda: [
                            event["aid"],
                            event["ComputerName"],
                            "node.exe",
                            event["CommandLine"],
                            "10.1.2.3",
                            int(event["LocalPort"]),
                        ],
                        "dns": lambda: [event["ComputerName"], "10.1.2.3", event["DomainName"]],
                    }[kind]()
                )
        self.send(200, {"tables": [{"columns": [{"name": name} for name in columns], "rows": rows}]})

    def elastic_query(self) -> None:
        query = self.json["query"]
        self.server.queries.append(query)
        if query.startswith("ROW"):
            self.send(200, {"columns": [{"name": "ok"}], "values": [[1]]})
            return
        rows = {
            "processes": lambda event: {
                "host.id": event["aid"],
                "host.name": event["ComputerName"],
                "host.os.type": "linux",
                "user.name": event["UserName"],
                "process.parent.name": event["ParentBaseFileName"],
                "process.name": event["ImageFileName"],
                "process.command_line": event["CommandLine"],
                "MatchReason": event["MatchReason"],
                "Executions": int(event["Executions"]),
                "FirstSeen": "2026-12-01T00:00:00.000Z",
            },
            "listeners": lambda event: {
                "host.id": event["aid"],
                "host.name": event["ComputerName"],
                "process.name": "node",
                "ListenAddress": "10.1.2.3",
                "ListenPort": int(event["LocalPort"]),
            },
            "dns": lambda event: {
                "host.id": event["aid"],
                "host.name": event["ComputerName"],
                "dns.question.name": event["DomainName"],
            },
        }[query_kind(query)]
        records = [rows(event) for event in self.server.events(query)]
        columns = list(records[0]) if records else []
        self.send(
            200,
            {"columns": [{"name": name} for name in columns], "values": [list(record.values()) for record in records]},
        )

    def chronicle_search(self, _instance: str) -> None:
        query = self.params["query"]
        self.server.queries.append(query)
        shapes = {
            "processes": lambda event: {
                "principal": {
                    "hostname": event["ComputerName"],
                    "assetId": event["aid"],
                    "platform": "WINDOWS",
                    "user": {"userid": event["UserName"]},
                    "process": {"file": {"fullPath": event["ParentBaseFileName"]}},
                },
                "target": {
                    "process": {"commandLine": event["CommandLine"], "file": {"fullPath": event["ImageFileName"]}}
                },
            },
            "listeners": lambda event: {
                "target": {
                    "hostname": event["ComputerName"],
                    "assetId": event["aid"],
                    "ip": ["10.1.2.3"],
                    "port": int(event["LocalPort"]),
                    "process": {"file": {"fullPath": "/usr/bin/node"}},
                },
            },
            "dns": lambda event: {
                "principal": {"hostname": event["ComputerName"], "assetId": event["aid"], "ip": ["10.1.2.3"]},
                "network": {"dns": {"questions": [{"name": event["DomainName"]}]}},
            },
        }
        build = shapes[query_kind(query)]
        events = []
        for event in self.server.events(query):
            for stamp in ("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"):
                events.append({"udm": {"metadata": {"eventTimestamp": stamp}, **build(event)}})
        self.send(200, {"events": events[: int(self.params.get("limit", "10000"))]})


ROUTES = [
    (r"/humio/api/v1/repositories/([^/]+)/queryjobs", "POST", _Handler.falcon_job_create),
    (r"/humio/api/v1/repositories/([^/]+)/queryjobs/([^/]+)", "GET", _Handler.falcon_job_poll),
    (r"/humio/api/v1/repositories/([^/]+)/queryjobs/([^/]+)", "DELETE", _Handler.falcon_job_delete),
    (r"/devices/entities/devices/v2", "POST", _Handler.devices),
    (r"/devices/queries/devices/v1", "GET", _Handler.device_search),
    (r"/real-time-response/combined/batch-init-session/v1", "POST", _Handler.rtr_init),
    (r"/real-time-response/combined/batch-command/v1", "POST", _Handler.rtr_command),
    (r"/real-time-response/entities/sessions/v1", "DELETE", _Handler.rtr_close),
    (r"/services/authentication/current-context", "GET", _Handler.splunk_context),
    (r"/services/search/jobs", "POST", _Handler.splunk_create),
    (r"/services/search/jobs/([^/]+)", "GET", _Handler.splunk_poll),
    (r"/services/search/jobs/([^/]+)", "DELETE", _Handler.splunk_delete),
    (r"/services/search/v2/jobs/([^/]+)/results", "GET", _Handler.splunk_results),
    (r"/v1/workspaces/([^/]+)/query", "POST", _Handler.sentinel_query),
    (r"/_query", "POST", _Handler.elastic_query),
    (r"/v1alpha/(.+):udmSearch", "GET", _Handler.chronicle_search),
]
