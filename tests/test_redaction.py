import time
import unittest

from mcpdr.core.redaction import MASK, mask, probe_safe_url, redact_args, redact_text, redact_tree, redact_url


class Mask(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(mask("ghp_" + "FAKEfake" * 4 + "9a2f"), "ghp_****9a2f")
        self.assertEqual(mask("AKIA" + "IOSFODNN7EXAMPLE"), "AKIA****MPLE")
        self.assertEqual(mask("abcdefghijklmnopqrstuvwx"), "abcd****uvwx")

    def test_short_values_reveal_nothing(self):
        for value in ("", "a", "hunter2", "Sup3rS3cret!", "sk-short", "ghp_tiny"):
            self.assertEqual(mask(value), MASK)

    def test_idempotent(self):
        for value in ("ghp_" + "FAKEfake" * 4 + "9a2f", "short", "abcdefghijklmnopqrstuvwx"):
            self.assertEqual(mask(mask(value)), mask(value))


class Text(unittest.TestCase):
    cases = [
        ("npx x --api-key hunter2hunter2 --port 3", "hunter2hunter2"),
        ("npx x --password='a b c' --port 3", "a b c"),
        ('x --token "quoted secret" y', "quoted secret"),
        ("docker run -e DB_PASSWORD=hunter2 img", "hunter2"),
        ("curl -H 'Authorization: Bearer abc.def-123' u", "abc.def-123"),
        ("curl -H X-Api-Key:hunter2secret u", "hunter2secret"),
        ("postgres://u:p@ss:word@h/db", "p@ss:word"),
        ("redis://:onlypass@h/0", "onlypass"),
        ("https://tokenonly@git.example/x", "tokenonly"),
        ("https://h/mcp?access_token=zzz999&x=1", "zzz999"),
        ("https://mcp.example/s/NDk4YzM1ODktOGU1Yi00abc123/sse", "NDk4YzM1ODktOGU1Yi00abc123"),
        ("https://mcp.example/123e4567-e89b-12d3-a456-426614174000/mcp", "123e4567-e89b-12d3-a456-426614174000"),
        ("$env:API_KEY='hunter2secret'; run", "hunter2secret"),
        ('{"api_key": "hunter2secret"}', "hunter2secret"),
        ("run Zq8vN3xK7mB2wR9tL4yH6pD1sF5gJ0cA now", "Zq8vN3xK7mB2wR9tL4yH6pD1sF5gJ0cA"),
        ("DB_PASSWORD=$uperSecret99", "$uperSecret99"),
    ]

    def test_secrets_are_removed_and_the_result_is_stable(self):
        for text, secret in self.cases:
            with self.subTest(text=text):
                once = redact_text(text)
                self.assertNotIn(secret, once)
                self.assertEqual(redact_text(once), once)

    def test_ordinary_text_is_untouched(self):
        for text in (
            "npx -y @modelcontextprotocol/server-github@2025.4.8",
            "http://10.0.0.42:3001/mcp",
            "python /Users/alice/dev/my_jira_mcp.py",
            "docker run acme/secret-manager:latest",
            "acme/mcp@sha256:" + "ab12" * 16,
            "docker run -e GITHUB_TOKEN ghcr.io/x/y:1.0.0",
            "API_KEY=${API_KEY}",
            "C:\\Users\\jo\\AppData\\Roaming\\Code\\User\\mcp.json",
            "git+https://github.com/x/y@" + "a1" * 20,
        ):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text), text)

    def test_known_secrets_are_removed_anywhere(self):
        self.assertNotIn("plainword", redact_text("x plainword y", ["plainword"]))

    def test_hostile_text_does_not_stall(self):
        started = time.monotonic()
        for text in ("a" * 100_000, "token" * 10_000, "-" * 50_000, "http://" * 10_000, "x://" * 10_000, "key=" * 20_000):
            redact_text(text)
        self.assertLess(time.monotonic() - started, 10)

    def test_tree(self):
        tree = redact_tree({"a": ["--token=hunter2secret", 5, None], "b": {"c": "postgres://u:pw@h"}})
        self.assertNotIn("hunter2secret", repr(tree))
        self.assertNotIn(":pw@", repr(tree))
        self.assertEqual(tree["a"][1:], [5, None])


class Args(unittest.TestCase):
    def test_flags_assignments_headers_and_known_values(self):
        args = ["--api-key", "hunter2", "-e", "X_TOKEN=a,b c", "--header", "Authorization: Bearer zz", "abc", "--port", "80"]
        redacted = redact_args(args, known=["abc"])
        self.assertEqual(
            redacted,
            ["--api-key", MASK, "-e", f"X_TOKEN={MASK}", "--header", f"Authorization: Bearer {MASK}", MASK, "--port", "80"],
        )
        self.assertEqual(redact_args(redacted), redacted)


class Urls(unittest.TestCase):
    def test_redact_url_survives_malformed_input(self):
        for url in ("http://[bad", "http://h:notaport/x", "", "//x", "http://u:p@[::1]:80/x"):
            self.assertNotIn("u:p@", redact_url(url))

    def test_probe_safe_url(self):
        self.assertEqual(probe_safe_url("HTTP://H.example:80/mcp#frag"), "http://h.example:80/mcp")
        self.assertEqual(probe_safe_url("http://[::1]:3000/mcp"), "http://[::1]:3000/mcp")
        for url in ("ftp://h/x", "http://", "http://h:99999/", "http://h/${X}", "http://<host>/mcp", "http://[bad"):
            with self.subTest(url=url):
                self.assertIsNone(probe_safe_url(url))


if __name__ == "__main__":
    unittest.main()
