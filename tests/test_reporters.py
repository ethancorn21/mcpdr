import csv
import io
import json
import unittest

from mcpdr.core.reporters import csv_reporter, json_reporter, markdown_reporter, summarize
from mcpdr.core.schema import AuditFinding, HostRecord, MCPServerRecord, MCPToolRecord, RunState


def state_with(*findings, **server_fields):
    state = RunState.new("crowdstrike")
    state.add_host(HostRecord("h", "box", "linux"))
    fields = {"server_id": "s", "name": "srv", "transport": "stdio", "source": "rtr_config", "host": "box", **server_fields}
    state.add_server(MCPServerRecord(**fields))
    state.add_findings(findings)
    return state


def finding(identifier="f", severity="HIGH", **fields):
    defaults = {"rule_id": "MCP-006", "category": "over_privileged", "title": "Title", "description": "d"}
    return AuditFinding(finding_id=identifier, severity=severity, **{**defaults, **fields})


class Csv(unittest.TestCase):
    def test_columns_and_order(self):
        state = state_with(finding("a", "INFO"), finding("b", "CRITICAL"), finding("c", "MEDIUM"))
        rows = list(csv.reader(io.StringIO(csv_reporter.render_findings(state))))
        self.assertEqual(
            rows[0], "severity,rule_id,category,host,user,harness,server_name,title,evidence,remediation".split(",")
        )
        self.assertEqual([row[0] for row in rows[1:]], ["CRITICAL", "MEDIUM", "INFO"])

    def test_spreadsheet_formulas_are_neutralized(self):
        for value in ("=cmd|' /C calc'!A0", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", " =1"):
            state = state_with(finding(evidence=value))
            row = list(csv.DictReader(io.StringIO(csv_reporter.render_findings(state))))[0]
            self.assertTrue(row["evidence"].startswith("'"), value)

    def test_newlines_and_control_characters_are_flattened(self):
        state = state_with(finding(evidence="a\nb\x1b[31mc\u202ed"))
        text = csv_reporter.render_findings(state)
        self.assertEqual(len(text.splitlines()), 2)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)

    def test_inventory(self):
        state = state_with(command="npx", args=["-y", "x"], env_keys=["K"], tools=[MCPToolRecord("t", risk_tags=["fs_write"])])
        row = list(csv.DictReader(io.StringIO(csv_reporter.render_inventory(state))))[0]
        self.assertEqual((row["server_name"], row["args"], row["tools"], row["risk_tags"]), ("srv", "'-y x", "t", "fs_write"))


class Markdown(unittest.TestCase):
    def test_headline_and_tables(self):
        text = markdown_reporter.render(state_with(finding(severity="CRITICAL", evidence="proof")))
        self.assertIn("1 critical findings need action now.", text)
        self.assertIn("| CRITICAL | MCP-006 |", text)
        self.assertIn("## MCP server inventory", text)

    def test_untrusted_text_cannot_break_out(self):
        hostile = "x | y\n# heading <script>alert(1)</script> ![i](http://evil) `code`"
        text = markdown_reporter.render(state_with(finding(evidence=hostile), name=hostile))
        self.assertNotIn("<script>", text)
        self.assertNotIn("\n# heading", text)
        self.assertNotIn("![i]", text)
        rows = [line for line in text.splitlines() if line.startswith("| HIGH")]
        self.assertEqual(rows[0].replace("\\|", "").count("|"), 9)

    def test_empty_run(self):
        text = markdown_reporter.render(RunState.new())
        self.assertIn("No findings.", text)


class Json(unittest.TestCase):
    def test_summary_and_run(self):
        state = state_with(finding(), auth_status="unauthenticated", is_vibe_coded=True)
        payload = json.loads(json_reporter.render(state))
        self.assertEqual(payload["summary"], summarize(state))
        self.assertEqual(payload["summary"]["unauthenticated_endpoints"], 1)
        self.assertEqual(payload["summary"]["vibe_coded_servers"], 1)
        self.assertEqual(RunState.from_dict(payload["run"]).findings, state.findings)


if __name__ == "__main__":
    unittest.main()
