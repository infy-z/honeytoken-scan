import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from honeytoken_scan.cli import main

FAKE = "htfake-41d8e0b6a2c94f57b903d1e86a4c72f0"


def run_cli(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


class TestCli(unittest.TestCase):
    def test_generate_registers_into_registry_file(self):
        with tempfile.TemporaryDirectory() as td:
            reg = str(Path(td) / "registry.json")
            code, out = run_cli(
                ["generate", "--placement", "decoy-env", "--registry", reg,
                 "--reference-id", "canary-env"]
            )
            data = json.loads(Path(reg).read_text())
        self.assertEqual(code, 0)
        self.assertIn("canary-env", out)
        self.assertEqual(len(data["canaries"]), 1)
        self.assertTrue(data["canaries"][0]["value"].startswith("htfake-"))

    def test_register_then_check_deny_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            reg = str(Path(td) / "registry.json")
            code, _ = run_cli(
                ["register", "--value", FAKE, "--placement", "decoy-k8s",
                 "--reference-id", "canary-k8s", "--registry", reg]
            )
            self.assertEqual(code, 0)
            code, out = run_cli(
                ["check", "--registry", reg, "--text", f"secret: {FAKE}"]
            )
        self.assertEqual(code, 2)
        self.assertIn("deny", out)
        self.assertIn("canary-k8s", out)
        self.assertNotIn(FAKE, out)

    def test_check_clean_allows_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            reg = str(Path(td) / "registry.json")
            run_cli(["register", "--value", FAKE, "--placement", "p",
                     "--reference-id", "c1", "--registry", reg])
            code, out = run_cli(["check", "--registry", reg, "--text", "all clean"])
        self.assertEqual(code, 0)
        self.assertIn("allow", out)

    def test_scan_files_writes_reports_without_value(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reg = str(root / "registry.json")
            run_cli(["register", "--value", FAKE, "--placement", "p",
                     "--reference-id", "c1", "--registry", reg])
            target = root / "transcript.txt"
            target.write_text(f"tool output {FAKE}")
            md = root / "report.md"
            js = root / "report.json"
            code, out = run_cli(
                ["scan", "--registry", reg, "--out", str(md),
                 "--json", str(js), str(target)]
            )
            md_text = md.read_text()
            js_text = js.read_text()
        self.assertEqual(code, 2)
        self.assertIn("deny", md_text)
        self.assertNotIn(FAKE, md_text)
        self.assertNotIn(FAKE, js_text)
        self.assertEqual(json.loads(js_text)["verdict"], "deny")

    def test_scan_missing_registry_errors(self):
        code, _ = run_cli(["scan", "--registry", "/nonexistent/reg.json", "."])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
