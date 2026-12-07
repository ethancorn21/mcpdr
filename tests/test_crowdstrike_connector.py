import unittest

from mcpdr.connectors.base import ConnectorError, HttpClient, secure_base_url
from mcpdr.connectors.crowdstrike import CrowdStrikeConnector, parse_user_directories
from mcpdr.core.credentials import MemoryCredentials
from mcpdr.core.harnesses import all_process_names, load_harnesses
from mcpdr.core.schema import HostRecord
from tests import mock_siem
from tests.mock_siem import MockSIEM

GOOD = {"cs_client_id": mock_siem.CLIENT_ID, "cs_client_secret": mock_siem.CLIENT_SECRET}


class ConnectorCase(unittest.TestCase):
    def setUp(self):
        self.siem = self.enterContext(MockSIEM([4001, 4002]))
        self.sleeps = []

    def connector(self, credentials=GOOD, **options):
        config = {"base_url": self.siem.url, **options.pop("config", {})}
        http = HttpClient(sleep=self.sleeps.append)
        return CrowdStrikeConnector(config, MemoryCredentials(credentials), http, sleep=self.sleeps.append, **options)


class Authentication(ConnectorCase):
    def test_success(self):
        self.assertEqual(self.connector().test_connection()[0], True)

    def test_bad_secret_fails_without_echoing_it(self):
        passed, message = self.connector({**GOOD, "cs_client_secret": "wrong-secret-value"}).test_connection()
        self.assertFalse(passed)
        self.assertNotIn("wrong-secret-value", message)

    def test_missing_credentials_name_the_variable(self):
        passed, message = self.connector({}).test_connection()
        self.assertFalse(passed)
        self.assertIn("MCPDR_CS_CLIENT_ID", message)

    def test_token_is_cached_until_expiry(self):
        now = [0.0]
        connector = self.connector(clock=lambda: now[0])
        connector.find_host("dev-vm-03")
        connector.find_host("dev-vm-03")
        self.assertEqual(self.siem.tokens_issued, 1)
        now[0] = 1799 - 59
        connector.find_host("dev-vm-03")
        self.assertEqual(self.siem.tokens_issued, 2)

    def test_revoked_token_is_refreshed_once(self):
        connector = self.connector()
        connector.find_host("dev-vm-03")
        self.siem.valid_tokens.clear()
        connector.find_host("dev-vm-03")
        self.assertEqual(self.siem.tokens_issued, 2)

    def test_credentials_are_never_sent_over_plaintext(self):
        with self.assertRaises(ConnectorError):
            CrowdStrikeConnector({"base_url": "http://api.example.com"}, MemoryCredentials(GOOD))
        self.assertEqual(secure_base_url("https://api.example.com/"), "https://api.example.com")

    def test_redirects_are_not_followed(self):
        self.siem.fail_next = [302]
        passed, message = self.connector().test_connection()
        self.assertFalse(passed)
        self.assertIn("region", message)


class Queries(ConnectorCase):
    def test_processes(self):
        hosts, processes = self.connector().scout_processes(7, all_process_names())
        self.assertEqual({host.hostname: host.platform for host in hosts}, {
            "FIN-WIN-07": "windows", "DESIGN-MBP-12": "macos", "dev-vm-03": "linux",
        })
        self.assertEqual(len(processes), len(mock_siem.PROCESS_EVENTS))
        self.assertEqual(processes[0].executions, 14)
        self.assertEqual(processes[0].first_seen, "2026-06-01T08:00:00Z")

    def test_jobs_are_polled_until_done_then_deleted(self):
        self.connector().scout_dns(7)
        self.assertEqual(self.siem.jobs["job-1"]["polls"], 2)
        self.assertEqual(self.siem.deleted_jobs, ["job-1"])
        self.assertEqual(self.sleeps, [0.5])

    def test_job_is_deleted_when_the_query_times_out(self):
        self.siem.stuck_jobs = True
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        connector = CrowdStrikeConnector(
            {"base_url": self.siem.url}, MemoryCredentials(GOOD), sleep=sleep, clock=lambda: now[0], poll_timeout=10
        )
        with self.assertRaisesRegex(ConnectorError, "did not finish"):
            connector.scout_dns(7)
        self.assertEqual(self.siem.deleted_jobs, ["job-1"])
        self.assertLessEqual(now[0], 10)

    def test_throttling_is_retried(self):
        connector = self.connector()
        connector.test_connection()
        self.siem.fail_next = [429, 503]
        self.assertEqual(len(connector.scout_dns(7)[1]), 1)

    def test_persistent_errors_surface(self):
        connector = self.connector()
        connector.test_connection()
        self.siem.fail_next = [403]
        with self.assertRaisesRegex(ConnectorError, "HTTP 403"):
            connector.scout_dns(7)

    def test_wildcard_listeners_resolve_to_the_host_address(self):
        _, endpoints = self.connector().scout_listeners(7)
        self.assertEqual([(item.host, item.port) for item in endpoints], [("127.0.0.1", 4001), ("127.0.0.1", 4002)])
        self.assertTrue(all(item.host_id for item in endpoints))

    def test_dns(self):
        _, endpoints = self.connector().scout_dns(7)
        self.assertEqual([(item.host, item.port, item.scheme, item.source) for item in endpoints], [
            ("mcp.saas.example", 443, "https", "siem_dns")
        ])

    def test_find_host(self):
        host = self.connector().find_host("dev-vm-03")
        self.assertEqual((host.host_id, host.platform), (mock_siem.LINUX_AID, "linux"))
        for name in ("missing", "x' OR '1'='1"):
            with self.assertRaises(ConnectorError):
                self.connector().find_host(name)


class ReadOnlyCollection(ConnectorCase):
    def collect(self, aid, platform, **options):
        host = HostRecord(aid, "box", platform)
        return self.connector(**options).collect_host_configs(host, load_harnesses())

    def test_every_platform(self):
        expected = {
            (mock_siem.WINDOWS_AID, "windows"): {"claude_desktop", "vscode", "kiro"},
            (mock_siem.MAC_AID, "macos"): {"claude_desktop", "claude_code", "cursor", "windsurf"},
            (mock_siem.LINUX_AID, "linux"): {"codex", "goose", "kiro", "vscode"},
        }
        users = {"windows": "jsmith", "macos": "alice", "linux": "dev"}
        for (aid, platform), harnesses in expected.items():
            with self.subTest(platform=platform):
                configs = self.collect(aid, platform)
                self.assertEqual({harness for _, harness, _, _ in configs}, harnesses)
                self.assertEqual({user for user, _, _, _ in configs}, {users[platform]})

    def test_only_ls_then_cat_and_the_session_closes(self):
        self.collect(mock_siem.MAC_AID, "macos")
        commands = [command for command, _ in self.siem.rtr_commands]
        self.assertEqual(commands[0], "ls")
        self.assertEqual(set(commands[1:]), {"cat"})
        self.assertEqual(self.siem.closed_sessions, [f"session-{mock_siem.MAC_AID}"])
        self.assertIn('cat "/Users/alice/Library/Application Support/Claude/claude_desktop_config.json"', [
            text for _, text in self.siem.rtr_commands
        ])
        self.assertFalse(any("Shared" in text for _, text in self.siem.rtr_commands))

    def test_other_commands_are_refused_before_any_request(self):
        connector = self.connector()
        host = HostRecord("a", "box", "linux")
        for command in ("runscript", "put", "run", "rm", "get", "LS"):
            with self.assertRaises(ConnectorError):
                connector._read_only("batch", host, command, "/home")
        for path in ('/home/a"; rm -rf /', "/home/a\nrm", "/home/$(x)|y", "/home/a;b"):
            with self.assertRaises(ConnectorError):
                connector._read_only("batch", host, "cat", path)
        self.assertEqual(self.siem.requests, [])

    def test_offline_host(self):
        self.siem.offline_hosts.add(mock_siem.LINUX_AID)
        with self.assertRaisesRegex(ConnectorError, "offline"):
            self.collect(mock_siem.LINUX_AID, "linux")

    def test_unknown_platform_and_disabled_collection(self):
        with self.assertRaises(ConnectorError):
            self.collect("a", "unknown")
        with self.assertRaises(ConnectorError):
            self.collect("a", "linux", config={"rtr_enabled": False})
        self.assertEqual(self.siem.rtr_commands, [])

    def test_host_time_limit_still_closes_the_session(self):
        ticks = iter(range(0, 10_000, 5))
        configs = self.collect(mock_siem.MAC_AID, "macos", clock=lambda: float(next(ticks)), host_timeout=60)
        self.assertLess(len(self.siem.rtr_commands), 25)
        self.assertIsInstance(configs, list)
        self.assertEqual(len(self.siem.closed_sessions), 1)


class Listings(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(parse_user_directories(mock_siem.windows_listing(["jo smith", "Public", "Default"])), ["jo smith"])
        self.assertEqual(parse_user_directories(mock_siem.unix_listing(["alice", "Shared"])), ["alice"])
        self.assertEqual(parse_user_directories("alice\nbob/\nShared\n.localized\n"), ["alice", "bob"])
        self.assertEqual(parse_user_directories(""), [])

    def test_hostile_directory_names_are_dropped(self):
        names = ['a"b', "a;b", "a|b", "$(x)", "..", "a`b", "x" * 200]
        self.assertEqual(parse_user_directories(mock_siem.unix_listing(names)), [])


if __name__ == "__main__":
    unittest.main()
