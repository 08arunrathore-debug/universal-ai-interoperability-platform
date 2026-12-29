"""CC.01 offline inventory contract; no external runtime required."""

import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from scripts import contextcon_preflight as preflight


class ContextConPreflightTest(unittest.TestCase):
    def test_version_parsing(self):
        for name, output, expected in (
            ("codex", "codex-cli 0.172.0-alpha.2\n", "0.172.0-alpha.2"),
            ("opencode", "2.7.0\n", "2.7.0"),
            ("meko", "meko version: v1.2.3\nGo 1.2.0\n", "1.2.3"),
            ("ollama", "Warning: client version is 0.40.26\n", "0.40.26"),
            ("ollama", "ollama version is 0.40.26\nWarning: client version is 0.40.25\n", None),
            ("codex", "token=secret version 1.2.3\n", None),
        ):
            with self.subTest(name=name, output=output):
                self.assertEqual(preflight.parse_version(name, output), expected)

    @patch("scripts.contextcon_preflight.shutil.which", return_value=None)
    def test_missing_binary(self, _which):
        self.assertEqual(preflight.probe("meko", None)["status"], "missing")

    @patch("scripts.contextcon_preflight.shutil.which", return_value="/usr/bin/meko")
    @patch("scripts.contextcon_preflight.subprocess.run")
    def test_probe_pins_and_isolated_environment(self, run, _which):
        run.return_value = subprocess.CompletedProcess([], 0, "meko 1.2.3", "")
        with patch.dict("os.environ", {"MEKO_API_KEY": "secret", "OPENAI_API_KEY": "secret"}):
            for expected, status in ((None, "unpinned"), ("1.2.3", "match"), ("1.2.4", "version_mismatch")):
                self.assertEqual(preflight.probe("meko", expected)["status"], status)
        _, kwargs = run.call_args
        self.assertNotIn("MEKO_API_KEY", kwargs["env"])
        self.assertNotIn("OPENAI_API_KEY", kwargs["env"])
        self.assertEqual(kwargs["env"]["OLLAMA_HOST"], "127.0.0.1:11434")
        self.assertEqual(kwargs["timeout"], 10)
        self.assertEqual(run.call_args.args[0][-1], "--version")

    @patch("scripts.contextcon_preflight.shutil.which", return_value="/usr/bin/meko")
    @patch("scripts.contextcon_preflight.subprocess.run")
    def test_failures_never_echo_output(self, run, _which):
        for failure, status in (
            (subprocess.TimeoutExpired("meko", 10), "timeout"),
            (OSError("secret"), "execution_error"),
        ):
            run.side_effect = failure
            row = preflight.probe("meko", "1.2.3")
            self.assertEqual(row["status"], status)
            self.assertNotIn("secret", json.dumps(row))
        run.side_effect = None
        run.return_value = subprocess.CompletedProcess([], 1, "", "secret")
        self.assertEqual(preflight.probe("meko", None)["status"], "nonzero_exit")
        run.return_value = subprocess.CompletedProcess([], 0, "secret", "")
        self.assertEqual(preflight.probe("meko", None)["status"], "unrecognized_version")

    @patch("scripts.contextcon_preflight.probe")
    def test_all_matches_are_not_live_acceptance(self, probe):
        probe.side_effect = lambda name, expected: {"tool": name, "status": "match"}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(preflight.main(["--meko-version", "1.2.3"]), 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["version_checks_passed"])
        self.assertFalse(report["live_integration_verified"])
        self.assertFalse(report["competition_eligibility_verified"])
        self.assertEqual(len(report["tools"]), 4)
        probe.side_effect = lambda name, expected: {"tool": name, "status": "missing"}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(preflight.main([]), 1)

    def test_reject_nonexact_pin(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            preflight.main(["--meko-version", "latest"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
