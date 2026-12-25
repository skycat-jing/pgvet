import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from pgvet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
HBA = os.path.join(EXAMPLES, "pg_hba.conf")
CONF = os.path.join(EXAMPLES, "postgresql.conf")
CLEAN_HBA = os.path.join(EXAMPLES, "clean_pg_hba.conf")
CLEAN_CONF = os.path.join(EXAMPLES, "clean_postgresql.conf")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="pg_hba.conf"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_examples_exit_one(self):
        code, out, _ = self.run_cli([HBA, CONF])
        self.assertEqual(code, 1)
        self.assertIn("trust-remote", out)
        self.assertIn("ssl-disabled", out)

    def test_clean_examples_exit_zero(self):
        code, out, _ = self.run_cli([CLEAN_HBA, CLEAN_CONF])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([HBA, CONF, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        path = self.write("host all all 10.0.0.0/8 md5\n")
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out, _ = self.run_cli([HBA, CONF, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 2)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "trust-remote" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/pg_hba.conf"])
        self.assertEqual(code, 2)

    def test_broken_hba_exits_two(self):
        path = self.write("host all all 10.0.0.0/8\n")
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)

    def test_directory_scan(self):
        path = self.write("host all all 10.0.0.0/8 trust\n", "pg_hba.conf")
        code, out, _ = self.run_cli([os.path.dirname(path)])
        self.assertEqual(code, 1)
        self.assertIn("trust-remote", out)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("trust-remote", out)

    def test_source_is_in_output(self):
        _, out, _ = self.run_cli([HBA, "--fail-on", "never"])
        self.assertIn("pg_hba.conf:", out)


if __name__ == "__main__":
    unittest.main()
