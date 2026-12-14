"""Focused authenticated archive version tests."""
from pathlib import Path
import tempfile
import unittest

from platform_core.postgres_backup import _MAGIC, _MAGIC_V2, _MAGIC_V3, _seal, _private_file, _open_archive
from platform_core.postgres_fence_backup import _v2_keys
from platform_core.postgres_v19_fenced_archive import _v3_keys, _decode
from platform_core.recovery import RecoveryError


class V19ArchiveTests(unittest.TestCase):
    def test_domains_are_distinct_and_deterministic(self):
        key = b"k"*32
        v3 = _v3_keys(key)
        self.assertEqual(v3,_v3_keys(key))
        self.assertEqual(len(set(v3+_v2_keys(key))),6)
        self.assertTrue(all(len(k)==32 for k in v3))

    def test_authenticated_v3_version_and_legacy_reader_refusal(self):
        key = _v3_keys(b"k"*32)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = _private_file(root/"archive")
            archive.write_bytes(b"PGDMPfixture")
            sealed = _private_file(root/"sealed")
            plain = _private_file(root/"plain")
            decoded = _private_file(root/"decoded")
            meta = dict(source="source",version=19,major=16,digest="a"*64,fence_digest="b"*64)
            _seal(archive,sealed,meta,key,magic=_MAGIC_V3)
            name, manifest = _decode(sealed,plain,decoded,key)
            self.assertEqual(name,"source")
            self.assertEqual(manifest.platform.version,19)
            self.assertEqual(manifest.fence_digest,"b"*64)
            self.assertEqual(decoded.read_bytes(),archive.read_bytes())
            for magic in (_MAGIC,_MAGIC_V2):
                with self.assertRaisesRegex(RecoveryError,"unsupported PostgreSQL backup format"):
                    _open_archive(sealed,plain,decoded,key,magic=magic)
            for invalid in (dict(meta,version=18),dict(meta,fence_digest="bad")):
                _seal(archive,sealed,invalid,key,magic=_MAGIC_V3)
                with self.assertRaisesRegex(RecoveryError,"invalid fence-aware backup metadata"):
                    _decode(sealed,plain,decoded,key)
