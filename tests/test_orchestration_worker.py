import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from platform_core.orchestration_worker import generate_key, load_key
from platform_core.identity_cli import AdminError

class OrchestrationWorkerKeyTests(unittest.TestCase):

    def test_private_key_generation_load_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / 'dispatch.key'
            result = subprocess.run([sys.executable, '-m', 'platform_core.orchestration_worker', 'generate-key', str(key)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            content = key.read_bytes()
            self.assertEqual(len(content), 32)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 384)
            self.assertNotIn(content.hex(), result.stdout + result.stderr)
            self.assertIsNotNone(load_key(key))
            with self.assertRaises(FileExistsError):
                generate_key(key)
            self.assertEqual(key.read_bytes(), content)

    def test_shared_directory_symlink_and_wrong_key_size_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            directory.chmod(493)
            with self.assertRaises(ValueError):
                generate_key(directory / 'key')
            directory.chmod(448)
            key = directory / 'key'
            key.write_bytes(b'short')
            key.chmod(384)
            with self.assertRaises(ValueError):
                load_key(key)
            alias = directory / 'alias'
            alias.symlink_to(key)
            with self.assertRaises(AdminError):
                load_key(alias)
