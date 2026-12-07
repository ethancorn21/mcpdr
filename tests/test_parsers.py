import json
import unittest

from mcpdr.core.harnesses import get_harness
from mcpdr.core.parsers.mcp_config import ConfigParseError, parse_config, strip_jsonc
from mcpdr.core.parsers.simple_yaml import YamlSubsetError, parse_simple_yaml
from tests.fixture_data import FIXTURES

SUFFIX = {"json": "json", "toml": "toml", "yaml": "yaml"}


def parse(harness_id, content, source="rtr_config", path=None):
    harness = get_harness(harness_id)
    text = content if isinstance(content, str) else json.dumps(content)
    return parse_config(text, harness, "box", "jo", path or f"/x/config.{SUFFIX[harness['format']]}", source=source)


def parse_fixture(harness_id, relative):
    path = FIXTURES / relative
    return parse_config(path.read_text(), get_harness(harness_id), "box", "jo", str(path))


def by_name(parsed):
    return {server.name: server for server in parsed.servers}


class Jsonc(unittest.TestCase):
    def test_comments_and_trailing_commas_go_but_strings_stay(self):
        text = '{ // a\n "u": "http://x//y", /* b */ "q": "say \\"//hi\\",}", "l": [1, 2, ], }'
        self.assertEqual(json.loads(strip_jsonc(text)), {"u": "http://x//y", "q": 'say "//hi",}', "l": [1, 2]})

    def test_unterminated_constructs_do_not_hang(self):
        for text in ('"abc', "/* open", "// open", '"a\\'):
            strip_jsonc(text)

    def test_vscode_fixture(self):
        servers = by_name(parse_fixture("vscode", "windows/Users/jsmith/AppData/Roaming/Code/User/mcp.json"))
        self.assertEqual(servers["sentry"].url, "https://mcp.sentry.dev/mcp")
        self.assertEqual(servers["warehouse"].command, "uvx")

    def test_vscode_settings_nested_and_literal_dotted_keys(self):
        self.assertIn("broken-ref", by_name(parse_fixture("vscode", "linux/home/dev/.config/Code/User/settings.json")))
        self.assertIn("a", by_name(parse("vscode", {"mcp.servers": {"a": {"command": "npx"}}})))

    def test_byte_order_mark(self):
        self.assertEqual(len(parse("cursor", "\ufeff" + json.dumps({"mcpServers": {"a": {"command": "x"}}})).servers), 1)


class Formats(unittest.TestCase):
    def test_codex_toml(self):
        servers = by_name(parse_fixture("codex", "linux/home/dev/.codex/config.toml"))
        self.assertEqual(set(servers), {"docs", "cluster"})
        self.assertEqual(servers["cluster"].env_keys, ["KUBE_TOKEN"])

    def test_goose_yaml_skips_builtin_extensions(self):
        servers = by_name(parse_fixture("goose", "linux/home/dev/.config/goose/config.yaml"))
        self.assertEqual(set(servers), {"ticket-triage"})
        self.assertEqual(servers["ticket-triage"].args[:2], ["run", "--directory"])
        self.assertTrue(servers["ticket-triage"].is_vibe_coded)

    def test_claude_code_project_scope(self):
        servers = by_name(parse_fixture("claude_code", "macos/Users/alice/.claude.json"))
        self.assertEqual(set(servers), {"time", "billing-search"})

    def test_opencode_list_command_and_environment(self):
        content = {"mcp": {"a": {"type": "local", "command": ["bun", "x", "pkg"], "environment": {"K": "v"}}}}
        server = parse("opencode", content).servers[0]
        self.assertEqual((server.command, server.args, server.env_keys), ("bun", ["x", "pkg"], ["K"]))

    def test_zed_nested_command(self):
        content = {"context_servers": {"a": {"command": {"path": "node", "args": ["/home/jo/s.js"], "env": {"K": "v"}}}}}
        server = parse("zed", content).servers[0]
        self.assertEqual((server.command, server.args, server.env_keys), ("node", ["/home/jo/s.js"], ["K"]))

    def test_continue_list_with_nested_transport(self):
        content = {"experimental": {"modelContextProtocolServers": [{"transport": {"type": "stdio", "command": "uvx"}}]}}
        self.assertEqual(parse("continue", content).servers[0].command, "uvx")

    def test_continue_yaml(self):
        text = "mcpServers:\n  - name: docs\n    command: npx\n    args:\n      - -y\n      - pkg@1.0.0\n"
        server = parse("continue", text, path="/x/config.yaml").servers[0]
        self.assertEqual((server.name, server.args), ("docs", ["-y", "pkg@1.0.0"]))

    def test_whole_command_in_one_string(self):
        server = parse("cursor", {"mcpServers": {"a": {"command": "npx -y pkg"}}}).servers[0]
        self.assertEqual((server.command, server.args), ("npx", ["-y", "pkg"]))

    def test_command_path_with_spaces_is_kept_whole(self):
        path = "C:\\Program Files\\thing\\run.exe"
        self.assertEqual(parse("cursor", {"mcpServers": {"a": {"command": path}}}).servers[0].command, path)

    def test_bad_input_raises_without_echoing_content(self):
        for harness_id, text in (("cursor", '{"token": "hunter2secret"'), ("codex", "token = hunter2secret"), ("cursor", "[]")):
            with self.subTest(text=text), self.assertRaises(ConfigParseError) as caught:
                parse(harness_id, text)
            self.assertNotIn("hunter2secret", str(caught.exception))

    def test_deeply_nested_input_is_rejected_cleanly(self):
        with self.assertRaises(ConfigParseError):
            parse("cursor", '{"a":' * 100_000)

    def test_odd_shapes_are_skipped(self):
        for block in (None, [], "x", {"a": None}, {"a": []}, {"a": {}}, {"a": {"command": 5}}, {"a": {"url": "ftp://x"}}):
            with self.subTest(block=block):
                self.assertEqual(parse("cursor", {"mcpServers": block}).servers, [])


class Yaml(unittest.TestCase):
    def test_subset(self):
        text = (
            "a: 1\nb: 'x: y' # note\nlist:\n- one\n- http://h:1/p\nflow: [p, \"q,r\"]\nmap: {k: v}\n"
            "text: |\n  line one\n  line two\nnest:\n  deep:\n    ok: true\nempty:\n"
        )
        self.assertEqual(
            parse_simple_yaml(text),
            {
                "a": 1,
                "b": "x: y",
                "list": ["one", "http://h:1/p"],
                "flow": ["p", "q,r"],
                "map": {"k": "v"},
                "text": "line one\nline two",
                "nest": {"deep": {"ok": True}},
                "empty": None,
            },
        )

    def test_unsupported_input_raises(self):
        for text in ("a: 1\n   b: 2\n", "just words\nmore"):
            with self.subTest(text=text), self.assertRaises(YamlSubsetError):
                parse_simple_yaml(text)


class Transport(unittest.TestCase):
    def test_detection(self):
        cases = [
            ({"command": "npx"}, "stdio"),
            ({"url": "https://h/mcp"}, "streamable-http"),
            ({"url": "https://h/sse"}, "sse"),
            ({"url": "https://h/x", "type": "sse"}, "sse"),
            ({"serverUrl": "https://h/sse/"}, "sse"),
            ({"httpUrl": "https://h/mcp"}, "streamable-http"),
        ]
        for entry, expected in cases:
            with self.subTest(entry=entry):
                self.assertEqual(parse("cursor", {"mcpServers": {"a": entry}}).servers[0].transport, expected)


class Endpoints(unittest.TestCase):
    def endpoints(self, entry, source="rtr_config"):
        return [item.url for item in parse("cursor", {"mcpServers": {"a": entry}}, source).endpoints]

    def test_remote_url_becomes_a_candidate(self):
        self.assertEqual(self.endpoints({"url": "http://10.0.0.42:3001/mcp"}), ["http://10.0.0.42:3001/mcp"])

    def test_bridge_target_becomes_a_candidate(self):
        entry = {"command": "npx", "args": ["-y", "mcp-remote", "https://h.example/mcp"]}
        self.assertEqual(self.endpoints(entry), ["https://h.example/mcp"])

    def test_remote_loopback_is_not_probed_from_here(self):
        for url in ("http://localhost:3000/mcp", "http://127.0.0.1:3000/mcp", "http://[::1]:3000/mcp"):
            self.assertEqual(self.endpoints({"url": url}), [])
            self.assertEqual(len(self.endpoints({"url": url}, "local_config")), 1)

    def test_credentials_never_reach_the_probe_url(self):
        self.assertEqual(self.endpoints({"url": "https://u:pw@h.example/mcp?api_key=abc&v=2"}), ["https://h.example/mcp?v=2"])
        self.assertEqual(self.endpoints({"url": "https://h.example/s/NDk4YzM1ODktOGU1Yi00abc123/mcp"}), [])
        self.assertEqual(self.endpoints({"url": "https://${HOST}/mcp"}), [])


class VibeCoded(unittest.TestCase):
    def vibe(self, command, *args):
        return parse("cursor", {"mcpServers": {"a": {"command": command, "args": list(args)}}}).servers[0].is_vibe_coded

    def test_local_scripts(self):
        for command in (
            ("python", "/Users/alice/dev/my_jira_mcp.py"),
            ("python3.12", "server.py"),
            ("C:\\Python312\\python.exe", "C:\\Users\\jo\\thing.py"),
            ("node", "./dist/index.js"),
            ("uv", "run", "--directory", "/home/jo/x", "serve"),
            ("bash", "~/run-it"),
            ("cmd", "/c", "node", "C:\\Users\\jo\\s.js"),
            ("env", "A=b", "deno", "run", "main.ts"),
            ("/home/jo/server.py",),
        ):
            with self.subTest(command=command):
                self.assertTrue(self.vibe(*command))

    def test_registry_packages(self):
        for command in (
            ("npx", "-y", "some-mcp"),
            ("uvx", "mcp-server-time"),
            ("pipx", "run", "x"),
            ("python", "-m", "mcp_server_fetch"),
            ("uv", "tool", "run", "x"),
            ("docker", "run", "img"),
            ("node", "/home/jo/node_modules/@modelcontextprotocol/server-x/dist/index.js"),
            ("deno", "run", "https://example.com/server.ts"),
        ):
            with self.subTest(command=command):
                self.assertFalse(self.vibe(*command))


class Secrets(unittest.TestCase):
    def test_values_reach_the_auditor_but_never_the_record(self):
        entry = {
            "command": "npx",
            "args": ["pkg", "--password", "hunter2hunter2", "-e", "API_KEY=inline-secret-1", "repeat-me-secret"],
            "env": {"MY_TOKEN": "repeat-me-secret", "PLAIN": "value"},
            "headers": {"X-Api-Key": "header-secret-9"},
        }
        parsed = parse("cursor", {"mcpServers": {"a": entry}})
        raw = {candidate.value for candidate in parsed.secrets}
        for secret in ("hunter2hunter2", "inline-secret-1", "repeat-me-secret", "header-secret-9"):
            self.assertIn(secret, raw)
            self.assertNotIn(secret, repr(parsed.servers))
            self.assertNotIn(secret, repr(parsed))
        self.assertEqual(parsed.servers[0].env_keys, ["MY_TOKEN", "PLAIN"])

    def test_metadata(self):
        entry = {"command": "x", "disabled": True, "autoApprove": ["*"]}
        metadata = parse("kiro", {"mcpServers": {"a": entry}}).servers[0].raw_metadata
        self.assertEqual(metadata, {"disabled": True, "auto_approve": ["*"]})

    def test_server_ids_are_deterministic_and_per_user(self):
        text, harness = json.dumps({"mcpServers": {"a": {"command": "x"}}}), get_harness("cursor")
        ids = [parse_config(text, harness, "box", user, "/p").servers[0].server_id for user in ("jo", "jo", "al")]
        self.assertEqual(ids[0], ids[1])
        self.assertNotEqual(ids[0], ids[2])


if __name__ == "__main__":
    unittest.main()
