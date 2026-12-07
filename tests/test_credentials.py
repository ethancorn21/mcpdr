import ctypes
import subprocess
import tempfile
import unittest
from pathlib import Path

from mcpdr.core import config, credentials
from mcpdr.core.credentials import (
    CREDENTIALW,
    CredentialError,
    CredentialStore,
    EnvOnlyBackend,
    MacBackend,
    SecretToolBackend,
    WindowsBackend,
)

SECRET = 'p"a\\s$s wörd'


class FakeRunner:
    def __init__(self, respond):
        self.calls = []
        self.respond = respond

    def __call__(self, argv, **options):
        self.calls.append((argv, options))
        code, output = self.respond(argv, options.get("input"))
        return subprocess.CompletedProcess(argv, code, output, "")


class FakeAdvapi32:
    def __init__(self):
        self.saved = {}
        self.error = 0
        self.freed = 0

    def CredWriteW(self, pointer, flags):
        record = pointer._obj
        blob = ctypes.string_at(record.CredentialBlob, record.CredentialBlobSize)
        self.saved[record.TargetName] = (record.Type, record.Persist, blob)
        return 1

    def CredReadW(self, target, kind, flags, output):
        if target not in self.saved:
            self.error = credentials.ERROR_NOT_FOUND
            return 0
        blob = self.saved[target][2]
        self.buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        self.record = CREDENTIALW()
        self.record.CredentialBlobSize = len(blob)
        self.record.CredentialBlob = ctypes.cast(self.buffer, ctypes.POINTER(ctypes.c_ubyte))
        output._obj.contents = self.record
        return 1

    def CredDeleteW(self, target, kind, flags):
        if self.saved.pop(target, None) is None:
            self.error = credentials.ERROR_NOT_FOUND
            return 0
        return 1

    def CredFree(self, pointer):
        self.freed += 1


class Windows(unittest.TestCase):
    def setUp(self):
        self.api = FakeAdvapi32()
        self.backend = WindowsBackend(self.api, lambda: self.api.error)

    def test_round_trip(self):
        self.assertIsNone(self.backend.get("cs_client_secret"))
        self.backend.set("cs_client_secret", SECRET)
        self.assertEqual(self.backend.get("cs_client_secret"), SECRET)
        kind, persist, _ = self.api.saved["mcpdr:cs_client_secret"]
        self.assertEqual((kind, persist), (1, 2))
        self.assertEqual(self.api.freed, 1)
        self.assertTrue(self.backend.delete("cs_client_secret"))
        self.assertFalse(self.backend.delete("cs_client_secret"))

    def test_other_errors_raise(self):
        self.api.CredReadW = lambda *args: 0
        self.api.CredWriteW = lambda *args: 0
        self.api.error = 5
        with self.assertRaises(CredentialError):
            self.backend.get("x")
        with self.assertRaises(CredentialError):
            self.backend.set("x", "y")


class Mac(unittest.TestCase):
    def test_round_trip_keeps_the_secret_off_the_command_line(self):
        keychain = {}

        def respond(argv, stdin):
            if argv[1] == "-i":
                words = stdin.split()
                keychain[words[words.index("-a") + 1]] = bytes.fromhex(words[words.index("-X") + 1]).decode()
                return 0, ""
            account = argv[argv.index("-a") + 1]
            if argv[1].startswith("delete"):
                return (0, "") if keychain.pop(account, None) else (44, "")
            return (0, keychain[account] + "\n") if account in keychain else (44, "")

        runner = FakeRunner(respond)
        backend = MacBackend(runner)
        self.assertIsNone(backend.get("k"))
        backend.set("k", SECRET)
        self.assertEqual(backend.get("k"), SECRET)
        self.assertTrue(backend.delete("k"))
        self.assertFalse(backend.delete("k"))
        for argv, options in runner.calls:
            self.assertEqual(argv[0], "/usr/bin/security")
            self.assertNotIn(SECRET, " ".join(argv))
            self.assertNotIn("shell", options)

    def test_silent_failure_is_caught(self):
        with self.assertRaises(CredentialError):
            MacBackend(FakeRunner(lambda argv, stdin: (44, ""))).set("k", "v")


class Linux(unittest.TestCase):
    def test_secret_travels_on_stdin(self):
        vault = {}

        def respond(argv, stdin):
            if argv[1] == "store":
                vault[argv[-1]] = stdin
                return 0, ""
            if argv[1] == "lookup":
                return (0, vault[argv[-1]]) if argv[-1] in vault else (1, "")
            return (0, "") if vault.pop(argv[-1], None) else (1, "")

        runner = FakeRunner(respond)
        backend = SecretToolBackend(runner)
        backend.set("k", SECRET)
        self.assertEqual(backend.get("k"), SECRET)
        self.assertTrue(backend.delete("k"))
        self.assertIsNone(backend.get("k"))
        for argv, _ in runner.calls:
            self.assertNotIn(SECRET, " ".join(argv))

    def test_locked_keyring_explains_the_fallback_without_the_secret(self):
        with self.assertRaises(CredentialError) as caught:
            SecretToolBackend(FakeRunner(lambda argv, stdin: (1, ""))).set("splunk_token", SECRET)
        self.assertIn("MCPDR_SPLUNK_TOKEN", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))

    def test_headless(self):
        backend = credentials.select_backend("linux", which=lambda name: None)
        self.assertIsInstance(backend, EnvOnlyBackend)
        with self.assertRaisesRegex(CredentialError, "MCPDR_SPLUNK_TOKEN"):
            CredentialStore(backend, {}).set("splunk_token", "x")

    def test_selection(self):
        self.assertIsInstance(credentials.select_backend("linux", which=lambda name: name), SecretToolBackend)
        self.assertIsInstance(credentials.select_backend("darwin"), MacBackend)


class Store(unittest.TestCase):
    def test_environment_wins(self):
        backend = SecretToolBackend(FakeRunner(lambda argv, stdin: (0, "from-keyring")))
        self.assertEqual(CredentialStore(backend, {"MCPDR_SPLUNK_TOKEN": "from-env"}).get("splunk_token"), "from-env")
        self.assertEqual(CredentialStore(backend, {}).get("splunk_token"), "from-keyring")

    def test_names_are_validated(self):
        for name in ("", "a b", "a;b", "-a", "a\nb"):
            with self.subTest(name=name), self.assertRaises(CredentialError):
                CredentialStore(EnvOnlyBackend(), {}).get(name)


class Config(unittest.TestCase):
    def test_paths(self):
        self.assertEqual(config.config_path("win32", {"APPDATA": "/roaming"}), Path("/roaming/mcpdr/config.json"))
        self.assertEqual(config.config_path("linux", {}), Path.home() / ".config/mcpdr/config.json")
        self.assertEqual(config.config_path("linux", {"MCPDR_CONFIG": "/x.json"}), Path("/x.json"))

    def test_round_trip_overlays_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "deep" / "config.json"
            self.assertEqual(config.load_config(path), config.DEFAULT_CONFIG)
            config.save_config({"crowdstrike": {"base_url": "https://x"}}, path)
            loaded = config.load_config(path)
            self.assertEqual(loaded["crowdstrike"]["base_url"], "https://x")
            self.assertEqual(loaded["crowdstrike"]["repository"], "search-all")
            path.write_text("{")
            with self.assertRaises(config.ConfigError):
                config.load_config(path)


if __name__ == "__main__":
    unittest.main()
