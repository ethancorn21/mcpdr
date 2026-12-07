from __future__ import annotations

import getpass
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from mcpdr.connectors import CONNECTORS, ConnectorError, create_connector
from mcpdr.connectors.crowdstrike import REGIONS
from mcpdr.core.config import load_config, save_config
from mcpdr.core.credentials import CredentialError, CredentialStore, MemoryCredentials, env_name

PLATFORM_NAMES = {"win32": "Windows", "darwin": "macOS"}


@dataclass(frozen=True)
class Field:
    key: str
    prompt: str
    secret: bool = False
    credential: bool = False
    default: str = ""


@dataclass(frozen=True)
class Provider:
    name: str
    menu: str
    guide: tuple[str, ...]
    fields: tuple[Field, ...]


PROVIDERS = (
    Provider(
        "crowdstrike",
        "CrowdStrike Falcon (NGSIEM / LogScale)",
        (
            "In the Falcon console:",
            "  Support and resources > Resources and tools > API clients and keys > Create API client",
            "",
            "Required scopes (scout):",
            "  NGSIEM: READ + WRITE   (WRITE only starts async search jobs; no log data is modified)",
            "  Hosts: READ            (maps hosts to names and operating systems)",
            "",
            "Optional scopes (collect configs through Real Time Response):",
            "  Real time response: READ + WRITE   (built-in ls and cat only; never RTR Admin or runscript)",
        ),
        (
            Field("cs_client_id", "Client ID", credential=True),
            Field("cs_client_secret", "Client secret", secret=True, credential=True),
        ),
    ),
    Provider(
        "sentinel",
        "Microsoft Sentinel / Defender",
        (
            "In Microsoft Entra ID, register an app and add a client secret.",
            "Grant the app the Log Analytics Reader role on the Sentinel workspace. Nothing else is needed.",
        ),
        (
            Field("tenant_id", "Tenant ID"),
            Field("workspace_id", "Log Analytics workspace ID"),
            Field("sentinel_client_id", "Application (client) ID", credential=True),
            Field("sentinel_client_secret", "Client secret", secret=True, credential=True),
        ),
    ),
    Provider(
        "splunk",
        "Splunk",
        (
            "Create a user whose role has only the search capability and read access to the CIM data models.",
            "Issue a token for that user: Settings > Tokens > New Token.",
        ),
        (
            Field("base_url", "Management URL (for example https://splunk.example.com:8089)"),
            Field("splunk_token", "Authentication token", secret=True, credential=True),
        ),
    ),
    Provider(
        "chronicle",
        "Google SecOps (Chronicle)",
        (
            "Use an identity with the Chronicle API Viewer role.",
            "Get a short-lived access token: gcloud auth print-access-token",
            "Tokens last about an hour; for later runs set MCPDR_CHRONICLE_TOKEN.",
        ),
        (
            Field("project", "Google Cloud project"),
            Field("region", "Region", default="us"),
            Field("instance", "SecOps instance (customer) ID"),
            Field("chronicle_token", "Access token", secret=True, credential=True),
        ),
    ),
    Provider(
        "elastic",
        "Elastic",
        (
            "Create an API key limited to the read and view_index_metadata privileges",
            "on logs-endpoint.events.*.",
        ),
        (
            Field("base_url", "Elasticsearch URL"),
            Field("elastic_api_key", "API key (encoded form)", secret=True, credential=True),
        ),
    ),
)


class SetupWizard:
    def __init__(
        self,
        store: CredentialStore | None = None,
        config_file: Path | None = None,
        ask: Callable[[str], str] = input,
        ask_secret: Callable[[str], str] = getpass.getpass,
        say: Callable[[str], None] = print,
        platform: str = sys.platform,
    ) -> None:
        self._store = store or CredentialStore()
        self._config_file = config_file
        self._ask = ask
        self._ask_secret = ask_secret
        self._say = say
        self._platform = platform

    def run(self) -> bool:
        self._announce_store()
        provider = self._choose_provider()
        self._say("")
        for line in provider.guide:
            self._say(line)
        self._say("")
        config = load_config(self._config_file)
        config["siem"] = provider.name
        section: dict[str, Any] = config.setdefault(provider.name, {})
        if provider.name == "crowdstrike":
            section["base_url"] = self._choose_region(str(section.get("base_url") or REGIONS["us-1"]))
        credentials: dict[str, str] = {}
        for field in provider.fields:
            value = self._prompt(field, "" if field.credential else str(section.get(field.key) or field.default))
            if field.credential:
                credentials[field.key] = value
            else:
                section[field.key] = value
        self._store_credentials(credentials)
        path = save_config(config, self._config_file)
        self._say(f"Saved settings to {path}")
        return self._test(provider.name, config, credentials)

    def _announce_store(self) -> None:
        name = PLATFORM_NAMES.get(self._platform, "Linux")
        if self._store.available:
            self._say(f"Detected {name}: credentials will be stored in {self._store.label}.")
        else:
            self._say(f"Detected {name} without a credential store: you will set environment variables instead.")

    def _choose_provider(self) -> Provider:
        self._say("\nWhich SIEM do you use?")
        for number, provider in enumerate(PROVIDERS, 1):
            self._say(f"  [{number}] {provider.menu}")
        while True:
            answer = self._ask("Choice [1]: ").strip() or "1"
            if answer.isdigit() and 1 <= int(answer) <= len(PROVIDERS):
                return PROVIDERS[int(answer) - 1]
            self._say(f"Enter a number from 1 to {len(PROVIDERS)}.")

    def _choose_region(self, current: str) -> str:
        while True:
            answer = self._ask(f"Falcon region ({', '.join(REGIONS)}) or API URL [{current}]: ").strip()
            if not answer:
                return current
            if answer.lower() in REGIONS:
                return REGIONS[answer.lower()]
            if answer.startswith(("https://", "http://127.0.0.1", "http://localhost")):
                return answer.rstrip("/")
            self._say("Enter a region name or an https URL.")

    def _prompt(self, field: Field, default: str) -> str:
        suffix = f" [{default}]" if default else ""
        while True:
            reader = self._ask_secret if field.secret else self._ask
            value = reader(f"{field.prompt}{suffix}: ").strip() or default
            if value:
                return value
            self._say("A value is required.")

    def _store_credentials(self, credentials: dict[str, str]) -> None:
        if self._store.available:
            try:
                for key, value in credentials.items():
                    self._store.set(key, value)
                self._say(f"Stored {len(credentials)} credentials in {self._store.label}.")
                return
            except CredentialError as error:
                self._say(f"Could not store credentials: {error}")
        self._say("Nothing secret was written to disk. Set these before running mcpdr:")
        for key in credentials:
            self._say(f"  {env_name(key)}")

    def _test(self, name: str, config: dict[str, Any], credentials: dict[str, str]) -> bool:
        self._say(f"Testing {CONNECTORS[name].display_name}...")
        try:
            passed, message = create_connector(name, config, MemoryCredentials(credentials)).test_connection()
        except ConnectorError as error:
            passed, message = False, str(error)
        self._say(f"{'Connected' if passed else 'Connection failed'}: {message}")
        return passed
