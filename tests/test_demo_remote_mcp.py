import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RemoteDemoTests(unittest.TestCase):
    def test_demo_runs_and_cleans_temporary_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["TMPDIR"] = tmp
            result = subprocess.run([sys.executable, str(ROOT / "scripts" / "demo_remote_mcp.py")],
                                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Published and retrieved shared context through the MCP SDK.", result.stdout)
            self.assertIn("Revoked identity rejected with HTTP 403.", result.stdout)
            self.assertIn("Temporary database and loopback server cleaned up.", result.stdout)
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
