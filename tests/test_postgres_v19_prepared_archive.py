from pathlib import Path
import tempfile
import unittest

from platform_core.postgres_backup import _MAGIC_V4,_MAGIC_V5,_seal,_open_archive,_private_file
from platform_core.postgres_v19_promotion_archive import _v4_keys
from platform_core.postgres_v19_prepared_archive import _v5_keys,_decode,_validate_evidence
from platform_core.recovery import RecoveryError


class PreparedArchiveTests(unittest.TestCase):
    def setUp(self):
        self.key=b"k"*32
        self.evidence=dict(policy="a"*64,prepared_approval="b"*64,
            prepared_challenge="c"*64,release="d"*64,profiles={"context":"context_role"})

    def test_domains_and_binding(self):
        keys=_v5_keys(self.key,self.evidence)
        self.assertEqual(keys,_v5_keys(self.key,self.evidence))
        self.assertEqual(len(set(keys+_v4_keys(self.key,self.evidence))),6)
        changed=_v5_keys(self.key,dict(self.evidence,prepared_approval="e"*64))
        self.assertEqual(keys[0],changed[0])
        self.assertNotEqual(keys[1:],changed[1:])

    def test_evidence_shape(self):
        self.assertEqual(_validate_evidence(self.evidence,"source"),self.evidence)
        for invalid in (dict(self.evidence,activation="e"*64),
                dict(self.evidence,prepared_approval="bad"),dict(self.evidence,profiles={}),
                dict(self.evidence,profiles={"unknown":"role"}),
                dict(self.evidence,profiles={"context":"same","dispatch":"same"}),
                dict(self.evidence,profiles={"context":[]})):
            with self.subTest(invalid=invalid),self.assertRaises(RecoveryError):
                _validate_evidence(invalid,"source")

    def test_v5_authenticated_metadata_and_legacy_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            archive=_private_file(root/"archive")
            archive.write_bytes(b"PGDMPfixture")
            sealed=_private_file(root/"sealed")
            plain=_private_file(root/"plain")
            decoded=_private_file(root/"decoded")
            enc,pk,fk=_v5_keys(self.key,self.evidence)
            meta=dict(source="source",version=19,major=16,digest="a"*64,
                fence_digest="b"*64,preparation_evidence=self.evidence)
            _seal(archive,sealed,meta,enc,magic=_MAGIC_V5)
            name,manifest,evidence,actual_pk,actual_fk=_decode(sealed,plain,decoded,self.key)
            self.assertEqual((name,evidence,actual_pk,actual_fk),("source",self.evidence,pk,fk))
            self.assertEqual(manifest.platform.version,19)
            self.assertEqual(decoded.read_bytes(),archive.read_bytes())
            with self.assertRaisesRegex(RecoveryError,"unsupported PostgreSQL backup format"):
                _open_archive(sealed,plain,decoded,enc,magic=_MAGIC_V4)
            with self.assertRaisesRegex(RecoveryError,"backup authentication failed"):
                _decode(sealed,plain,decoded,b"x"*32)
            _seal(archive,sealed,dict(meta,preparation_evidence={}),enc,magic=_MAGIC_V5)
            with self.assertRaises(RecoveryError):
                _decode(sealed,plain,decoded,self.key)
