import ast
import io
import sys
import tokenize
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = sorted([*(ROOT / "mcpdr").rglob("*.py"), *(ROOT / "tests").rglob("*.py")])


def imports(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node.module


class Architecture(unittest.TestCase):
    def test_only_the_standard_library_is_imported(self):
        allowed = sys.stdlib_module_names | {"mcpdr", "tests"}
        for path in SOURCES:
            for name in imports(path):
                with self.subTest(path=path.name, module=name):
                    self.assertIn(name.split(".")[0], allowed)

    def test_core_does_not_know_about_the_cli_or_connectors(self):
        for path in (ROOT / "mcpdr" / "core").rglob("*.py"):
            for name in imports(path):
                with self.subTest(path=path.name, module=name):
                    self.assertFalse(name == "argparse" or name.startswith(("mcpdr.cli", "mcpdr.connectors")))

    def test_connectors_do_not_know_about_the_cli(self):
        for path in (ROOT / "mcpdr" / "connectors").rglob("*.py"):
            self.assertFalse([name for name in imports(path) if name == "argparse" or name.startswith("mcpdr.cli")])

    def test_core_never_runs_a_shell(self):
        for path in SOURCES:
            if path.is_relative_to(ROOT / "mcpdr"):
                self.assertNotIn("shell=True", path.read_text(encoding="utf-8"))

    def test_packaging_declares_no_dependencies_and_lists_every_package(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(project["project"]["dependencies"], [])
        self.assertEqual(project["project"]["scripts"]["mcpdr"], "mcpdr.cli.main:main")
        packages = {
            ".".join(path.parent.relative_to(ROOT).parts) for path in (ROOT / "mcpdr").rglob("__init__.py")
        }
        self.assertLessEqual(packages, set(project["tool"]["setuptools"]["packages"]))

    def test_code_carries_no_comments(self):
        for path in SOURCES:
            tokens = tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline)
            comments = [token.string for token in tokens if token.type == tokenize.COMMENT]
            with self.subTest(path=path.name):
                self.assertEqual(comments, [])


if __name__ == "__main__":
    unittest.main()
