import contextlib
import csv
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcpdr.cli import banner, main as cli
from mcpdr.cli.local_collector import LocalCollector, local_platform
from mcpdr.cli.setup_wizard import SetupWizard
from mcpdr.connectors import CONNECTORS
from mcpdr.core.credentials import CredentialStore, EnvOnlyBackend
from mcpdr.core.harnesses import load_harnesses
from mcpdr.core.schema import HostRecord, RunState
from tests import mock_siem
from tests.fixture_data import CONFIG_SECRETS, FAKE_SECRETS, FIXTURES
from tests.mock_mcp_servers import MockMCPServers
from tests.mock_siem import MockSIEM


class MemoryBackend:
    label = "test store"
    available = True

    def __init__(self):
        self.values = {}

    def set(self, key, value):
        self.values[key] = value

    def get(self, key):
        return self.values.get(key)

    def delete(self, key):
        return self.values.pop(key, None) is not None


class CliCase(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(contextlib.chdir(self.folder))
        environ = {key: value for key, value in os.environ.items() if not key.startswith("MCPDR_")}
        environ |= {"MCPDR_CONFIG": str(self.folder / "config.json"), "HOME": str(self.folder / "home")}
        self.enterContext(mock.patch.dict(os.environ, environ, clear=True))

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as error:
                code = error.code
        return code, out.getvalue(), err.getvalue()


class Banner(CliCase):
    def test_top_level_help_shows_the_banner_on_stderr_only(self):
        for argv in ((), ("--help",)):
            code, out, err = self.run_cli(*argv)
            self.assertEqual(code, 0)
            self.assertIn("usage: mcpdr", out)
            self.assertIn("########", err)
            self.assertNotIn("########", out)

    def test_color_needs_a_terminal_and_no_opt_out(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        for stream, environ, colored in ((Terminal(), {}, True), (Terminal(), {"NO_COLOR": "1"}, False), (io.StringIO(), {}, False)):
            banner.show(stream, environ)
            self.assertEqual("\x1b[" in stream.getvalue(), colored)

    def test_art_is_plain_ascii_and_fits_a_terminal(self):
        for left, right in banner.ROWS:
            self.assertTrue((left + right).isascii())
        self.assertLessEqual(max(map(len, banner.render().splitlines())), 80)

    def test_quiet_commands(self):
        for argv in (("queries", "--siem", "splunk"), ("harnesses", "--list")):
            code, _, err = self.run_cli(*argv)
            self.assertEqual((code, err), (0, ""))


class Information(CliCase):
    def test_queries(self):
        for name in CONNECTORS:
            code, out, _ = self.run_cli("queries", "--siem", name, "--days", "3")
            self.assertEqual(code, 0)
            self.assertEqual(out.count("====="), 6)
            self.assertIn("kiro", out)
        self.assertEqual(self.run_cli("queries")[1].count("====="), 30)

    def test_harnesses(self):
        _, out, _ = self.run_cli("harnesses")
        self.assertEqual(sum(not line.startswith(" ") for line in out.splitlines()), 16)

    def test_bad_usage(self):
        for argv in (("nope",), ("scan", "--days", "0"), ("probe", "--rate", "-1"), ("queries", "--siem", "x")):
            self.assertEqual(self.run_cli(*argv)[0], 2)

    def test_missing_and_corrupt_state_files(self):
        self.assertEqual(self.run_cli("report")[0], 1)
        Path("run.json").write_text("{")
        code, _, err = self.run_cli("report")
        self.assertEqual(code, 1)
        self.assertIn("not valid JSON", err)

    def test_missing_credentials(self):
        with mock.patch("mcpdr.core.credentials.select_backend", return_value=EnvOnlyBackend()):
            code, _, err = self.run_cli("scout")
        self.assertEqual(code, 1)
        self.assertIn("MCPDR_CS_CLIENT_ID", err)


class Stages(CliCase):
    def setUp(self):
        super().setUp()
        self.servers = self.enterContext(MockMCPServers())
        self.siem = self.enterContext(MockSIEM([server.port for server in self.servers.all]))

    def test_each_stage_in_turn(self):
        mock_url = ("--mock-url", self.siem.url)
        self.assertEqual(self.run_cli("scout", *mock_url)[0], 0)
        state = RunState.from_json(Path("run.json").read_text())
        self.assertEqual(len(state.hosts), 3)
        self.assertEqual(state.mcp_servers, {})

        self.assertEqual(self.run_cli("collect", "--from-state", "run.json", *mock_url)[0], 0)
        self.assertGreater(len(RunState.from_json(Path("run.json").read_text()).mcp_servers), 15)

        state = RunState.from_json(Path("run.json").read_text())
        state.candidate_endpoints = [item for item in state.candidate_endpoints if item.source == "siem_listener"]
        Path("run.json").write_text(state.to_json())
        code, out, _ = self.run_cli("probe", "--from-state", "run.json", "--rate", "200", "--timeout", "1")
        self.assertEqual(code, 0)
        self.assertIn("2 unauthenticated MCP, 1 protected, 1 not MCP", out)

        code, out, _ = self.run_cli("report", "--format", "csv")
        rules = {row["rule_id"] for row in csv.DictReader(io.StringIO(out))}
        self.assertEqual(rules, {f"MCP-{number:03}" for number in range(1, 11)})
        for secret in FAKE_SECRETS:
            self.assertNotIn(secret, Path("run.json").read_text() + out)

    def test_run_files_are_private(self):
        self.run_cli("scout", "--mock-url", self.siem.url)
        self.assertEqual(stat.S_IMODE(Path("run.json").stat().st_mode), 0o600)

    def test_collect_one_host_and_max_hosts(self):
        mock_url = ("--mock-url", self.siem.url)
        self.run_cli("collect", "--host", "dev-vm-03", *mock_url)
        self.assertEqual(set(RunState.from_json(Path("run.json").read_text()).hosts), {mock_siem.LINUX_AID})
        self.run_cli("scout", "--state", "two.json", *mock_url)
        _, out, _ = self.run_cli("collect", "--from-state", "two.json", "--max-hosts", "1", *mock_url)
        self.assertRegex(out, r"Hosts read:\s+1")

    def test_offline_host_is_a_warning(self):
        self.siem.offline_hosts.add(mock_siem.MAC_AID)
        code, out, err = self.run_cli("scan", "--skip-probe", "--format", "json", "--mock-url", self.siem.url)
        self.assertEqual(code, 0)
        self.assertIn("warning: DESIGN-MBP-12", err)
        self.assertIn("FIN-WIN-07", out)

    def test_scan_skips(self):
        code, out, _ = self.run_cli(
            "scan", "--skip-rtr", "--skip-probe", "--format", "json", "--mock-url", self.siem.url, "--state", "s.json"
        )
        self.assertEqual(code, 0)
        self.assertEqual(self.siem.rtr_commands, [])
        self.assertEqual([call for server in self.servers.all for call in server.calls], [])
        self.assertEqual(json.loads(out)["summary"]["hosts"], 3)
        self.assertTrue(Path("s.json").exists())

    def test_mock_url_must_be_local(self):
        code, _, err = self.run_cli("scout", "--mock-url", "https://evil.example")
        self.assertEqual(code, 2)
        self.assertIn("this machine", err)

    def test_probe_targets_file(self):
        Path("targets.txt").write_text(f"# servers\n\n{self.servers.streamable.url}/mcp\n127.0.0.1:{self.servers.website.port}\n")
        code, out, _ = self.run_cli("probe", "--targets", "targets.txt", "--rate", "200", "--timeout", "1")
        self.assertEqual(code, 0)
        self.assertIn("Probed 2 endpoints: 1 unauthenticated MCP, 0 protected, 1 not MCP", out)

    def test_bad_target(self):
        for line in ("no-port", "ftp://x/y", "http://[bad"):
            Path("targets.txt").write_text(line)
            self.assertEqual(self.run_cli("probe", "--targets", "targets.txt")[0], 2)

    def test_inventory_and_output_file(self):
        self.run_cli("collect", "--host", "dev-vm-03", "--mock-url", self.siem.url)
        code, out, _ = self.run_cli("report", "--format", "csv", "--inventory", "-o", "inv.csv")
        self.assertEqual((code, out), (0, ""))
        self.assertIn("ticket-triage", Path("inv.csv").read_text())
        self.assertEqual(self.run_cli("report", "--format", "md", "--inventory")[0], 2)


class Local(CliCase):
    def test_collects_from_the_home_directory(self):
        home = {"windows": "windows/Users/jsmith", "macos": "macos/Users/alice", "linux": "linux/home/dev"}
        with mock.patch.object(Path, "home", return_value=FIXTURES / home[local_platform()]):
            code, out, _ = self.run_cli("collect", "--local")
        self.assertEqual(code, 0)
        text = Path("run.json").read_text()
        self.assertGreater(len(RunState.from_json(text).mcp_servers), 2)
        for secret in CONFIG_SECRETS:
            self.assertNotIn(secret, text + out)

    def test_every_platform_layout(self):
        for platform, home in (("windows", "windows/Users/jsmith"), ("macos", "macos/Users/alice"), ("linux", "linux/home/dev")):
            host = HostRecord("h", "box", platform)
            configs = LocalCollector(FIXTURES / home, "u").collect_host_configs(host, load_harnesses())
            self.assertGreaterEqual(len(configs), 3, platform)

    def test_empty_home(self):
        code, out, _ = self.run_cli("collect", "--local")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"MCP servers:\s+0")

    def test_unreadable_file_is_a_warning(self):
        with mock.patch.object(Path, "is_file", side_effect=PermissionError):
            code, _, err = self.run_cli("collect", "--local")
        self.assertEqual(code, 0)
        self.assertIn("could not read", err)

    def test_malformed_config_is_a_warning(self):
        target = self.folder / "home/.cursor/mcp.json"
        target.parent.mkdir(parents=True)
        target.write_text('{"mcpServers": {"a": {"env": {"TOKEN": "hunter2secret"')
        code, _, err = self.run_cli("collect", "--local")
        self.assertEqual(code, 0)
        self.assertIn("could not parse", err)
        self.assertNotIn("hunter2secret", err)


class Setup(CliCase):
    def wizard(self, answers, secrets, backend):
        spoken, answers, secrets = [], iter(answers), iter(secrets)
        wizard = SetupWizard(
            store=CredentialStore(backend, {}),
            config_file=self.folder / "config.json",
            ask=lambda prompt: next(answers),
            ask_secret=lambda prompt: next(secrets),
            say=spoken.append,
            platform="linux",
        )
        return wizard.run(), "\n".join(spoken)

    def test_crowdstrike(self):
        backend = MemoryBackend()
        with MockSIEM() as siem:
            passed, spoken = self.wizard(["9", "1", "bad", siem.url, mock_siem.CLIENT_ID], [mock_siem.CLIENT_SECRET], backend)
        self.assertTrue(passed)
        self.assertEqual(backend.values["cs_client_secret"], mock_siem.CLIENT_SECRET)
        saved = (self.folder / "config.json").read_text()
        self.assertEqual(json.loads(saved)["crowdstrike"]["base_url"], siem.url)
        self.assertNotIn(mock_siem.CLIENT_SECRET, saved + spoken)
        for fragment in ("NGSIEM: READ + WRITE", "Hosts: READ", "Real time response", "API clients and keys"):
            self.assertIn(fragment, spoken)

    def test_region_names(self):
        wizard = SetupWizard(store=CredentialStore(MemoryBackend(), {}), ask=lambda prompt: "EU-1", say=lambda text: None)
        self.assertEqual(wizard._choose_region("x"), "https://api.eu-1.crowdstrike.com")

    def test_no_store_writes_no_secret(self):
        with MockSIEM() as siem:
            passed, spoken = self.wizard(["1", siem.url, mock_siem.CLIENT_ID], [mock_siem.CLIENT_SECRET], EnvOnlyBackend())
        self.assertTrue(passed)
        self.assertIn("MCPDR_CS_CLIENT_SECRET", spoken)
        for path in self.folder.rglob("*"):
            if path.is_file():
                self.assertNotIn(mock_siem.CLIENT_SECRET, path.read_text())

    def test_failed_connection(self):
        with MockSIEM() as siem:
            passed, spoken = self.wizard(["1", siem.url, mock_siem.CLIENT_ID], ["wrong"], MemoryBackend())
        self.assertFalse(passed)
        self.assertIn("Connection failed", spoken)

    def test_splunk(self):
        with MockSIEM() as siem:
            passed, _ = self.wizard(["3", siem.url], [mock_siem.STATIC_TOKEN], MemoryBackend())
        self.assertTrue(passed)


if __name__ == "__main__":
    unittest.main()
