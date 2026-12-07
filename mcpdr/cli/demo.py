from __future__ import annotations

import importlib
import importlib.util
import sys
from contextlib import ExitStack
from pathlib import Path
from types import ModuleType
from typing import Callable

from mcpdr.connectors.crowdstrike import CrowdStrikeConnector
from mcpdr.core.credentials import MemoryCredentials
from mcpdr.core.pipeline import run_audit, run_collect, run_probe, run_scout, shortlist_hosts
from mcpdr.core.prober import Prober, ProbeSettings
from mcpdr.core.schema import RunState

PACKAGE = "mcpdr._demo"


class DemoUnavailable(RuntimeError):
    pass


def _load(name: str) -> ModuleType:
    if importlib.util.find_spec(PACKAGE) is None and PACKAGE not in sys.modules:
        source = Path(__file__).resolve().parents[2] / "tests"
        entry = source / "__init__.py"
        if not (source / "mock_siem.py").is_file():
            raise DemoUnavailable("the demo needs the mock servers in tests/; run it from a source checkout")
        spec = importlib.util.spec_from_file_location(PACKAGE, entry, submodule_search_locations=[str(source)])
        if spec is None or spec.loader is None:
            raise DemoUnavailable("the demo mock servers could not be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[PACKAGE] = module
        spec.loader.exec_module(module)
    return importlib.import_module(f"{PACKAGE}.{name}")


def run_demo(log: Callable[[str], None]) -> RunState:
    siem_module = _load("mock_siem")
    mcp_module = _load("mock_mcp_servers")
    with ExitStack() as stack:
        servers = stack.enter_context(mcp_module.MockMCPServers())
        siem = stack.enter_context(siem_module.MockSIEM([server.port for server in servers.all]))
        log(f"demo: mock Falcon API on {siem.url}, {len(servers.all)} local test servers")
        connector = CrowdStrikeConnector(
            {"base_url": siem.url, "repository": "search-all", "rtr_enabled": True},
            MemoryCredentials(
                {"cs_client_id": siem_module.CLIENT_ID, "cs_client_secret": siem_module.CLIENT_SECRET}
            ),
        )
        state = RunState.new(connector.name)
        run_scout(state, connector, 7, log)
        run_collect(state, connector, shortlist_hosts(state, 25), "rtr_config", log)
        run_probe(state, Prober(ProbeSettings(rate=50.0, timeout=2.0, workers=5, scope="loopback")), log)
        return run_audit(state)
