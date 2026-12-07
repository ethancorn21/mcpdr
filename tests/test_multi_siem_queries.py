import re
import unittest

from mcpdr.connectors import CONNECTORS, ConnectorError, create_connector
from mcpdr.connectors.base import HttpClient, HttpResponse, listener_address, normalize_platform, regex_escape, to_iso
from mcpdr.core.credentials import MemoryCredentials
from mcpdr.core.harnesses import all_process_names
from mcpdr.core.rules import siem_patterns
from mcpdr.core.schema import HostRecord
from tests import mock_siem
from tests.mock_siem import MockSIEM

REQUIRED = {
    "crowdstrike": {
        "processes": ["#event_simpleName=ProcessRollup2", "ParentBaseFileName", "CommandLine", "groupBy(["],
        "listeners": ["NetworkListenIP4", "ContextProcessId", "TargetProcessId", 'LocalAddressIP4!="127.0.0.1"', "LocalPort=*"],
        "dns": ["#event_simpleName=DnsRequest", r"(^|\.)mcp\.", "modelcontextprotocol"],
    },
    "sentinel": {
        "processes": ["DeviceProcessEvents", "InitiatingProcessFileName", "ProcessCommandLine", "ago(7d)"],
        "listeners": ["DeviceNetworkEvents", 'ActionType == "ListeningConnectionCreated"', "127.0.0.1"],
        "dns": ["DnsEvents", "modelcontextprotocol"],
    },
    "splunk": {
        "processes": ["datamodel=Endpoint.Processes", "parent_process_name", "earliest=-7d"],
        "listeners": ["datamodel=Network_Traffic", "dest_port", "127.0.0.1"],
        "dns": ["datamodel=Network_Resolution", "modelcontextprotocol"],
    },
    "chronicle": {
        "processes": ['metadata.event_type = "PROCESS_LAUNCH"', "principal.process.file.full_path", "command_line"],
        "listeners": ['metadata.event_type = "NETWORK_CONNECTION"', "target.port", "127.0.0.1"],
        "dns": ['metadata.event_type = "NETWORK_DNS"', "modelcontextprotocol"],
    },
    "elastic": {
        "processes": ["FROM logs-endpoint", "process.parent.name", "process.command_line", "7 days"],
        "listeners": ["source.ip", "source.port", "127.0.0.1"],
        "dns": ["dns.question.name", "modelcontextprotocol"],
    },
}


def queries(name, processes=None, days=7):
    connector = create_connector(name, {}, MemoryCredentials({}))
    return connector.build_queries(days, all_process_names() if processes is None else processes)


class QueryContracts(unittest.TestCase):
    def test_every_connector_is_covered(self):
        self.assertEqual(set(CONNECTORS), set(REQUIRED))

    def test_required_fragments(self):
        for name, kinds in REQUIRED.items():
            built = queries(name)
            self.assertEqual(set(built), {"processes", "listeners", "dns"})
            for kind, fragments in kinds.items():
                for fragment in fragments:
                    with self.subTest(siem=name, kind=kind, fragment=fragment):
                        self.assertIn(fragment, built[kind])

    def test_every_harness_process_is_in_the_query(self):
        for name in CONNECTORS:
            query = queries(name)["processes"]
            for process in all_process_names():
                stem = process.lower().removesuffix(".exe")
                with self.subTest(siem=name, process=process):
                    self.assertTrue(stem in query or regex_escape(stem) in query)

    def test_new_harnesses_flow_into_every_query(self):
        for name in CONNECTORS:
            with self.subTest(siem=name):
                self.assertIn("brandnewagent", queries(name, ["brandnewagent.exe"])["processes"])
                self.assertNotIn("brandnewagent", queries(name)["processes"])

    def test_lookback_is_applied(self):
        self.assertIn("ago(30d)", queries("sentinel", days=30)["processes"])
        self.assertIn("earliest=-30d", queries("splunk", days=30)["dns"])
        self.assertIn("30 days", queries("elastic", days=30)["listeners"])

    def test_brackets_and_quotes_balance(self):
        for name in CONNECTORS:
            for kind, query in queries(name).items():
                with self.subTest(siem=name, kind=kind):
                    self.assertEqual(query.count('"') % 2, 0)
                    bare = re.sub(r"\\.|\[[^\]\s]*\]", "", query)
                    for left, right in ("()", "{}"):
                        self.assertEqual(bare.count(left), bare.count(right))


class PatternBehaviour(unittest.TestCase):
    def parent_matches(self, value):
        pattern = re.search(r"ParentBaseFileName=/(.+)/i", queries("crowdstrike")["processes"]).group(1)
        return bool(re.search(pattern, value, re.IGNORECASE))

    def test_parent_regex_is_anchored(self):
        for value in ("cursor.exe", "Cursor", "kiro", "Cursor Helper (Plugin)", "q", "CLAUDE.EXE", "pycharm64.exe"):
            self.assertTrue(self.parent_matches(value), value)
        for value in ("mycursor.exe", "sqlservr.exe", "explorer.exe", "codecov", "q.exe.bak"):
            self.assertFalse(self.parent_matches(value), value)

    def test_runtime_regex(self):
        pattern = re.search(r"\| ImageFileName=/(.+)/i", queries("crowdstrike")["processes"]).group(1)
        for value in ("\\Device\\X\\node.exe", "/usr/bin/python3.12", "/opt/uvx", "python"):
            self.assertTrue(re.search(pattern, value, re.IGNORECASE), value)
        for value in ("/usr/bin/nodemon", "C:\\x\\mongod.exe", "/usr/bin/pythonista"):
            self.assertFalse(re.search(pattern, value, re.IGNORECASE), value)

    def test_explicit_regex(self):
        pattern = siem_patterns()["explicit_mcp_regex"]
        for value in (
            "npx -y @modelcontextprotocol/server-github",
            "uvx mcp-server-time",
            "python -m mcp_server_git",
            "fastmcp run x.py",
            "server --transport sse",
            "npx -y some-random-mcp",
            "python my_jira_mcp.py",
        ):
            self.assertTrue(re.search(pattern, value, re.IGNORECASE), value)
        for value in ("node server.js", "claude --mcp-config x", "tcpdump -i eth0", "python setup.py"):
            self.assertFalse(re.search(pattern, value, re.IGNORECASE), value)


class LiveMocks(unittest.TestCase):
    def setUp(self):
        self.siem = self.enterContext(MockSIEM([4001, 4002]))

    def connector(self, name, **extra):
        config = {
            "base_url": self.siem.url,
            "login_url": self.siem.url,
            "tenant_id": "tenant",
            "workspace_id": "workspace",
            "project": "project",
            "region": "us",
            "instance": "instance",
            **extra,
        }
        credentials = MemoryCredentials(
            {
                "cs_client_id": mock_siem.CLIENT_ID,
                "cs_client_secret": mock_siem.CLIENT_SECRET,
                "sentinel_client_id": mock_siem.CLIENT_ID,
                "sentinel_client_secret": mock_siem.CLIENT_SECRET,
                "splunk_token": mock_siem.STATIC_TOKEN,
                "elastic_api_key": mock_siem.STATIC_TOKEN,
                "chronicle_token": mock_siem.STATIC_TOKEN,
            }
        )
        connector = CONNECTORS[name](config, credentials)
        connector._sleep = lambda seconds: None
        return connector

    def test_every_connector_normalizes_to_the_same_records(self):
        expected = {(event["ComputerName"], event["UserName"], event["CommandLine"]) for event in mock_siem.PROCESS_EVENTS}
        for name in CONNECTORS:
            with self.subTest(siem=name):
                connector = self.connector(name)
                self.assertTrue(connector.test_connection()[0], connector.test_connection())
                hosts, processes = connector.scout_processes(7, all_process_names())
                self.assertEqual({(item.hostname, item.user, item.command_line) for item in processes}, expected)
                self.assertEqual({host.hostname for host in hosts}, {"FIN-WIN-07", "DESIGN-MBP-12", "dev-vm-03"})
                self.assertLessEqual({item.match_reason for item in processes}, {"explicit_mcp", "ai_client_child"})
                _, endpoints = connector.scout_listeners(7)
                self.assertEqual({item.port for item in endpoints}, {4001, 4002})
                _, domains = connector.scout_dns(7)
                self.assertEqual([item.host for item in domains], ["mcp.saas.example"])

    def test_bad_credentials_are_reported(self):
        for name in CONNECTORS:
            with self.subTest(siem=name):
                connector = self.connector(name)
                connector.credentials = MemoryCredentials({})
                passed, message = connector.test_connection()
                self.assertFalse(passed)
                self.assertIn("missing credential", message)

    def test_splunk_polls_and_cleans_up(self):
        self.connector("splunk").scout_dns(7)
        self.assertEqual(self.siem.jobs["job-1"]["polls"], 2)
        self.assertEqual(self.siem.deleted_jobs, ["job-1"])

    def test_chronicle_aggregates_repeats(self):
        _, processes = self.connector("chronicle").scout_processes(7, all_process_names())
        self.assertEqual({item.executions for item in processes}, {2})
        self.assertEqual(processes[0].first_seen, "2026-12-01T00:00:00Z")
        self.assertEqual(processes[0].last_seen, "2026-12-02T00:00:00Z")


class Helpers(unittest.TestCase):
    def test_unknown_connector(self):
        with self.assertRaises(ConnectorError):
            create_connector("nope", {}, MemoryCredentials({}))

    def test_listener_address(self):
        host = HostRecord("h", "box", "linux", ips=["10.0.0.7"])
        self.assertEqual(listener_address("0.0.0.0", host), "10.0.0.7")
        self.assertEqual(listener_address("::", host), "10.0.0.7")
        self.assertEqual(listener_address("10.0.0.9", host), "10.0.0.9")
        self.assertEqual(listener_address("::ffff:10.0.0.9", host), "10.0.0.9")
        self.assertIsNone(listener_address("127.0.0.1", host))
        self.assertIsNone(listener_address("::1", host))
        self.assertIsNone(listener_address("0.0.0.0", None))

    def test_platforms(self):
        for value, expected in (
            ("Windows11", "windows"),
            ("Mac", "macos"),
            ("Darwin", "macos"),
            ("Ubuntu", "linux"),
            (None, "unknown"),
        ):
            self.assertEqual(normalize_platform(value), expected)

    def test_timestamps(self):
        for value in ("1780819200000", 1780819200, "1780819200.5", 1780819200000000):
            self.assertEqual(to_iso(value), "2026-06-07T08:00:00Z")
        self.assertEqual(to_iso("2026-12-01T00:00:00Z"), "2026-12-01T00:00:00Z")
        self.assertIsNone(to_iso(None))

    def test_error_bodies_are_redacted(self):
        token = "ghp_" + "FAKEfake" * 4 + "9a2f"
        response = HttpResponse(400, {}, f'{{"error": "bad token={token}"}}'.encode())
        with self.assertRaises(ConnectorError) as caught:
            response.require("x")
        self.assertNotIn("FAKEfakeFAKE", str(caught.exception))

    def test_unreachable_api(self):
        with self.assertRaisesRegex(ConnectorError, "could not reach"):
            HttpClient(timeout=1).request("GET", "http://127.0.0.1:9/")


if __name__ == "__main__":
    unittest.main()
