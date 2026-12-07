import unittest

from mcpdr.core import harnesses

EXPECTED = {
    "claude_desktop",
    "claude_code",
    "cursor",
    "vscode",
    "kiro",
    "windsurf",
    "cline",
    "roo_code",
    "codex",
    "gemini_cli",
    "zed",
    "opencode",
    "amazon_q",
    "goose",
    "continue",
    "jetbrains",
}


class Registry(unittest.TestCase):
    def test_all_sixteen_harnesses_are_present_once(self):
        ids = [harness["id"] for harness in harnesses.load_harnesses()]
        self.assertEqual(len(ids), 16)
        self.assertEqual(set(ids), EXPECTED)

    def test_every_entry_is_complete(self):
        for harness in harnesses.load_harnesses():
            with self.subTest(harness=harness["id"]):
                self.assertTrue(harness["display_name"])
                self.assertTrue(harness["process_names"])
                self.assertTrue(harness["servers_keys"])
                self.assertIn(harness["format"], ("json", "toml", "yaml"))
                for platform in harnesses.PLATFORMS:
                    paths = harness["config_paths"][platform]
                    self.assertTrue(paths)
                    for path in paths:
                        self.assertTrue(path.startswith("~\\" if platform == "windows" else "~/"), path)
                        self.assertNotIn("/" if platform == "windows" else "\\", path)

    def test_callers_cannot_corrupt_the_registry(self):
        harnesses.load_harnesses()[0]["process_names"].append("evil")
        self.assertNotIn("evil", harnesses.all_process_names())

    def test_process_names_are_unique_ignoring_case(self):
        names = [name.lower() for name in harnesses.all_process_names()]
        self.assertEqual(len(names), len(set(names)))
        for name in ("kiro.exe", "cursor", "claude", "codex", "q", "pycharm64.exe"):
            self.assertIn(name, names)

    def test_unknown_harness(self):
        with self.assertRaises(KeyError):
            harnesses.get_harness("nope")


class Paths(unittest.TestCase):
    def expand(self, harness_id, platform, user):
        home = harnesses.home_for_user(platform, user)
        return harnesses.config_paths(harnesses.get_harness(harness_id), platform, home)

    def test_expansion_per_platform(self):
        self.assertEqual(
            self.expand("claude_desktop", "windows", "jo"),
            ["C:\\Users\\jo\\AppData\\Roaming\\Claude\\claude_desktop_config.json"],
        )
        self.assertEqual(
            self.expand("claude_desktop", "macos", "jo"),
            ["/Users/jo/Library/Application Support/Claude/claude_desktop_config.json"],
        )
        self.assertEqual(self.expand("kiro", "linux", "jo"), ["/home/jo/.kiro/settings/mcp.json"])
        self.assertEqual(self.expand("codex", "linux", "root"), ["/root/.codex/config.toml"])


if __name__ == "__main__":
    unittest.main()
