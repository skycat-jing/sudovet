import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from sudovet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
EXAMPLE = os.path.join(EXAMPLES, "sudoers")
CLEAN = os.path.join(EXAMPLES, "sudoers.clean")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_example_exits_one(self):
        code, out, _ = self.run_cli([EXAMPLE])
        self.assertEqual(code, 1)
        self.assertIn("nopasswd-all", out)

    def test_clean_example_exits_zero(self):
        code, out, _ = self.run_cli([CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([EXAMPLE, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out, _ = self.run_cli([EXAMPLE, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "defaults-requiretty-off" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/sudoers"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_directory_layout(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        with open(os.path.join(folder, "sudoers"), "w", encoding="utf-8") as handle:
            handle.write("alice ALL=(ALL) NOPASSWD: ALL\n")
        os.mkdir(os.path.join(folder, "sudoers.d"))
        with open(os.path.join(folder, "sudoers.d", "deploy"), "w", encoding="utf-8") as handle:
            handle.write("deploy ALL=(root) /usr/bin/systemctl restart app\n")
        with open(os.path.join(folder, "sudoers.d", "backup~"), "w", encoding="utf-8") as handle:
            handle.write("bob ALL=(ALL) NOPASSWD: ALL\n")
        code, out, _ = self.run_cli([folder, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 2)
        self.assertEqual(len(payload["findings"]), 1)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("nopasswd-all", out)

    def test_empty_directory_exits_two(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        code, _, err = self.run_cli([folder])
        self.assertEqual(code, 2)
        self.assertIn("no sudoers files", err)


if __name__ == "__main__":
    unittest.main()
