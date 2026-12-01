"""Architecture guardrail (ADR-005): the domain layer is framework-free and stdlib-only."""
import ast
import pathlib
import sys
import unittest

DOMAIN = pathlib.Path(__file__).resolve().parents[2] / "app" / "domain"
MAX_LINES = 400   # "avoid giant files"


class DomainPurityTests(unittest.TestCase):
    def py_files(self):
        return [p for p in DOMAIN.rglob("*.py") if p.name != "__init__.py"]

    def test_domain_imports_only_stdlib_or_app(self):
        offenders = []
        for p in self.py_files():
            for node in ast.walk(ast.parse(p.read_text())):
                mods = ([a.name for a in node.names] if isinstance(node, ast.Import)
                        else [node.module or ""] if isinstance(node, ast.ImportFrom) and node.level == 0 else [])
                for m in mods:
                    top = m.split(".")[0]
                    if top and top != "app" and top not in sys.stdlib_module_names:
                        offenders.append(f"{p.name}: {m}")
        self.assertEqual(offenders, [])

    def test_domain_does_not_import_outer_layers(self):
        bad = []
        for p in self.py_files():
            for node in ast.walk(ast.parse(p.read_text())):
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    if node.module.startswith(("app.api", "app.infra", "app.workers", "app.application")):
                        bad.append(f"{p.name}: {node.module}")
        self.assertEqual(bad, [])

    def test_no_giant_files(self):
        big = {p.name: n for p in self.py_files() if (n := len(p.read_text().splitlines())) > MAX_LINES}
        self.assertEqual(big, {})


if __name__ == "__main__":
    unittest.main()
