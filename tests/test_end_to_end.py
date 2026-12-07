import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.fixture_data import CONFIG_SECRETS, FAKE_SECRETS, FIXTURES

ROOT = Path(__file__).resolve().parents[1]


def run_mcpdr(*argv, cwd):
    environ = {key: value for key, value in os.environ.items() if not key.startswith("MCPDR_")}
    environ |= {"PYTHONPATH": str(ROOT), "HOME": str(cwd), "MCPDR_CONFIG": str(Path(cwd) / "config.json")}
    return subprocess.run(
        [sys.executable, "-m", "mcpdr", *argv], cwd=cwd, env=environ, capture_output=True, text=True, timeout=120
    )


class Demo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.runs = {name: run_mcpdr("demo", "--format", name, "--state", f"{name}.json", cwd=cls.folder) for name in ("md", "csv", "json")}
        cls.payload = json.loads(cls.runs["json"].stdout)
        cls.run_state = cls.payload["run"]

    def findings(self, rule_id):
        return [item for item in self.run_state["findings"] if item["rule_id"] == rule_id]

    def test_fixtures_really_contain_the_fake_secrets(self):
        text = "".join(path.read_text() for path in FIXTURES.rglob("*") if path.is_file())
        for secret in CONFIG_SECRETS:
            self.assertIn(secret, text)

    def test_every_format_succeeds(self):
        for name, result in self.runs.items():
            self.assertEqual(result.returncode, 0, (name, result.stderr))
            self.assertIn("########", result.stderr)
            self.assertNotIn("########", result.stdout)
            self.assertNotIn("Traceback", result.stderr)

    def test_no_secret_appears_anywhere(self):
        for name, result in self.runs.items():
            saved = (self.folder / f"{name}.json").read_text()
            for secret in FAKE_SECRETS:
                for label, text in (("stdout", result.stdout), ("stderr", result.stderr), ("run file", saved)):
                    with self.subTest(format=name, where=label, secret=secret[:8]):
                        self.assertNotIn(secret, text)

    def test_every_planted_secret_is_found(self):
        self.assertEqual(len(self.findings("MCP-003")), len(FAKE_SECRETS))

    def test_every_rule_fires(self):
        self.assertEqual({item["rule_id"] for item in self.run_state["findings"]}, {f"MCP-{n:03}" for n in range(1, 11)})

    def test_expected_findings(self):
        expected = {
            "MCP-001": {"ops-toolbox", "legacy-dictionary"},
            "MCP-002": {"ops-toolbox"},
            "MCP-004": {"host-ops", "cluster"},
            "MCP-005": {"filesystem"},
            "MCP-006": {"ops-toolbox", "aws-ops"},
            "MCP-007": {"random", "warehouse", "aws-ops", "cluster"},
            "MCP-008": {"jira-helper", "ticket-triage", "k8s_helper.py"},
            "MCP-009": {"team-search"},
            "MCP-010": {"ops-toolbox"},
        }
        for rule_id, names in expected.items():
            with self.subTest(rule=rule_id):
                self.assertEqual({item["server_name"] for item in self.findings(rule_id)}, names)

    def test_safe_servers_are_listed_without_findings(self):
        flagged = {item["server_name"] for item in self.run_state["findings"]}
        inventory = {item["name"] for item in self.run_state["mcp_servers"].values()}
        for name in ("safe-docs", "time", "fetch", "docs", "sentry", "broken-ref", "design-notes"):
            self.assertIn(name, inventory)
            self.assertNotIn(name, flagged)

    def test_auth_states(self):
        states = [item["auth_status"] for item in self.run_state["mcp_servers"].values()]
        self.assertEqual((states.count("unauthenticated"), states.count("auth_required")), (2, 1))

    def test_the_process_seen_in_the_siem_and_in_a_config_is_one_server(self):
        names = [item["name"] for item in self.run_state["mcp_servers"].values()]
        self.assertEqual(names.count("jira-helper"), 1)
        self.assertFalse([name for name in names if "my_jira_mcp" in name])

    def test_csv_is_clean_and_sorted(self):
        rows = list(csv.DictReader(io.StringIO(self.runs["csv"].stdout)))
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        ranks = [order.index(row["severity"]) for row in rows]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(len(rows), self.payload["summary"]["findings"])

    def test_markdown(self):
        text = self.runs["md"].stdout
        self.assertTrue(text.startswith("# MCPDR audit report"))
        self.assertIn("5 critical findings need action now.", text)

    def test_saved_run_produces_the_same_report(self):
        result = run_mcpdr("report", "--state", "json.json", "--format", "json", cwd=self.folder)
        again = json.loads(result.stdout)
        self.assertEqual(again["run"]["findings"], self.run_state["findings"])

    def test_no_banner(self):
        result = run_mcpdr("demo", "--no-banner", "--format", "csv", cwd=self.folder)
        self.assertNotIn("########", result.stderr)

    def test_demo_works_outside_the_repository_folder(self):
        self.assertFalse((self.folder / "tests").exists())
        self.assertEqual(self.runs["md"].returncode, 0)


if __name__ == "__main__":
    unittest.main()
