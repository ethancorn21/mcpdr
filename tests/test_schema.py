import json
import unittest

from mcpdr.core.schema import (
    AuditFinding,
    CandidateEndpoint,
    HostRecord,
    MCPServerRecord,
    MCPToolRecord,
    ProcessObservation,
    RunState,
    SchemaError,
    stable_id,
)


def sample_state() -> RunState:
    state = RunState.new("crowdstrike")
    state.add_host(HostRecord("h1", "laptop", "macos", ips=["10.0.0.5"], sources=["siem"]))
    state.add_process(ProcessObservation("h1", "laptop", "al", "cursor", "node", "node x.js", "ai_client_child"))
    state.add_endpoint(CandidateEndpoint(url="http://10.0.0.5:3000/mcp", host="10.0.0.5", port=3000))
    state.add_server(
        MCPServerRecord(
            server_id="s1",
            name="srv",
            transport="stdio",
            source="local_config",
            command="node",
            tools=[MCPToolRecord("t", "does things", {"properties": {"a": {}}}, ["shell_exec"])],
        )
    )
    state.add_findings([AuditFinding("f1", "MCP-001", "CRITICAL", "unauth_endpoint", "t", "d")])
    return state


class RoundTrip(unittest.TestCase):
    def test_json_round_trip_preserves_everything(self):
        state = sample_state()
        restored = RunState.from_json(state.to_json())
        self.assertEqual(restored, state)

    def test_unknown_fields_are_ignored(self):
        data = sample_state().to_dict()
        data["hosts"]["h1"]["added_later"] = True
        self.assertEqual(RunState.from_dict(data).hosts["h1"].hostname, "laptop")

    def test_bad_documents_raise_schema_error(self):
        for text in ("not json", "[]", "{}", json.dumps({"schema_version": "2.0"})):
            with self.subTest(text=text), self.assertRaises(SchemaError):
                RunState.from_json(text)
        with self.assertRaises(SchemaError):
            RunState.from_dict({"schema_version": "1.0", "hosts": {"h": {"hostname": "x"}}})


class Identity(unittest.TestCase):
    def test_stable_id_is_deterministic_and_order_sensitive(self):
        self.assertEqual(stable_id("a", "b"), stable_id("a", "b"))
        self.assertNotEqual(stable_id("a", "b"), stable_id("b", "a"))
        self.assertNotEqual(stable_id("ab", ""), stable_id("a", "b"))
        self.assertEqual(stable_id(None), stable_id(""))


class Merging(unittest.TestCase):
    def test_hosts_merge(self):
        state = RunState.new()
        state.add_host(HostRecord("h", "box", "unknown", ips=["10.0.0.1"], sources=["siem"]))
        state.add_host(HostRecord("h", "box", "linux", ips=["10.0.0.1", "10.0.0.2"], sources=["rtr"]))
        host = state.hosts["h"]
        self.assertEqual((host.platform, host.ips, host.sources), ("linux", ["10.0.0.1", "10.0.0.2"], ["siem", "rtr"]))

    def test_processes_and_endpoints_deduplicate(self):
        state = sample_state()
        state.add_process(ProcessObservation("h1", "laptop", "al", "cursor", "node", "node x.js", "ai_client_child", 9))
        self.assertEqual([process.executions for process in state.processes], [9])
        self.assertFalse(state.add_endpoint(CandidateEndpoint("http://10.0.0.5:3000/mcp", "10.0.0.5", 3000)))

    def test_findings_sort_by_severity_and_deduplicate(self):
        state = sample_state()
        state.add_findings(
            [
                AuditFinding("f2", "MCP-007", "MEDIUM", "supply_chain", "t", "d"),
                AuditFinding("f1", "MCP-001", "CRITICAL", "unauth_endpoint", "updated", "d"),
            ]
        )
        self.assertEqual([(f.finding_id, f.title) for f in state.findings], [("f1", "updated"), ("f2", "t")])

    def test_recollecting_a_probed_server_keeps_probe_results(self):
        state = sample_state()
        state.mcp_servers["s1"].auth_status = "unauthenticated"
        state.add_server(MCPServerRecord("s1", "srv", "stdio", "local_config", command="node"))
        self.assertEqual(state.mcp_servers["s1"].auth_status, "unauthenticated")
        self.assertEqual(len(state.mcp_servers["s1"].tools), 1)


class SecretHygiene(unittest.TestCase):
    secret = "ghp_" + "FAKEfake" * 4 + "9a2f"

    def test_every_mutator_redacts(self):
        state = RunState.new()
        state.add_process(ProcessObservation("h", "h", "u", "p", "i", f"x --token {self.secret}", "explicit_mcp"))
        state.add_endpoint(
            CandidateEndpoint(f"http://u:{self.secret}@10.0.0.1/mcp?token={self.secret}", "10.0.0.1", 80)
        )
        state.add_server(
            MCPServerRecord(
                "s",
                "n",
                "stdio",
                "rtr_config",
                command=f"run-{self.secret}",
                args=["--key", self.secret],
                url=f"https://x/?k={self.secret}",
                tools=[MCPToolRecord("t", f"uses {self.secret}", {"default": self.secret})],
                raw_metadata={"x": [self.secret]},
            )
        )
        state.add_findings([AuditFinding("f", "MCP-003", "HIGH", "c", "t", "d", evidence=self.secret)])
        self.assertNotIn(self.secret, repr(state))
        self.assertEqual(state.candidate_endpoints[0].url, "http://10.0.0.1/mcp")

    def test_serialization_redacts_even_direct_mutation(self):
        state = sample_state()
        state.mcp_servers["s1"].raw_metadata["oops"] = self.secret
        self.assertNotIn(self.secret, state.to_json())


if __name__ == "__main__":
    unittest.main()
