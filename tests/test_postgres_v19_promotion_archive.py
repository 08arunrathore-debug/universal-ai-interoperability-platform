from pathlib import Path
import tempfile
import unittest

from platform_core.postgres_backup import _MAGIC_V3,_MAGIC_V4,_seal,_private_file,_open_archive
from platform_core.postgres_v19_fenced_archive import _v3_keys
from platform_core.postgres_v19_promotion_archive import _v4_keys,_decode,_validate_evidence
from platform_core.recovery import RecoveryError


class PromotionArchiveTests(unittest.TestCase):
    def setUp(self):
        self.key=b"k"*32
        self.evidence=dict(policy="a"*64,prepared_approval="b"*64,prepared_challenge="c"*64,
            release="d"*64,activation="e"*64,activation_approval="f"*64,
            profiles={"context":"context_role"})

    def test_distinct_domains_bind_promotion_metadata(self):
        keys=_v4_keys(self.key,self.evidence)
        self.assertEqual(keys,_v4_keys(self.key,self.evidence))
        self.assertEqual(len(set(keys+_v3_keys(self.key))),6)
        changed=_v4_keys(self.key,dict(self.evidence,activation="1"*64))
        self.assertEqual(keys[0],changed[0])
        self.assertNotEqual(keys[1:],changed[1:])

    def test_evidence_validation(self):
        self.assertEqual(_validate_evidence(self.evidence,"source"),self.evidence)
        for invalid in (dict(self.evidence,activation="bad"),dict(self.evidence,extra=True),
                dict(self.evidence,profiles={"unknown":"role"}),
                dict(self.evidence,profiles={"context":"same","dispatch":"same"}),
                dict(self.evidence,profiles={"context":[]}),
                dict(self.evidence,profiles={})):
            with self.subTest(invalid=invalid),self.assertRaises(RecoveryError):
                _validate_evidence(invalid,"source")

    def test_authenticated_v4_and_older_reader_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            archive=_private_file(root/"archive")
            archive.write_bytes(b"PGDMPfixture")
            sealed=_private_file(root/"sealed")
            plain=_private_file(root/"plain")
            decoded=_private_file(root/"decoded")
            enc,pk,fk=_v4_keys(self.key,self.evidence)
            meta=dict(source="source",version=19,major=16,digest="a"*64,
                fence_digest="b"*64,promotion_evidence=self.evidence)
            _seal(archive,sealed,meta,enc,magic=_MAGIC_V4)
            name,manifest,evidence,actual_pk,actual_fk=_decode(sealed,plain,decoded,self.key)
            self.assertEqual((name,evidence,actual_pk,actual_fk),("source",self.evidence,pk,fk))
            self.assertEqual(manifest.platform.version,19)
            self.assertEqual(decoded.read_bytes(),archive.read_bytes())
            with self.assertRaisesRegex(RecoveryError,"unsupported PostgreSQL backup format"):
                _open_archive(sealed,plain,decoded,enc,magic=_MAGIC_V3)
            with self.assertRaisesRegex(RecoveryError,"backup authentication failed"):
                _decode(sealed,plain,decoded,b"x"*32)
            _seal(archive,sealed,dict(meta,promotion_evidence={}),enc,magic=_MAGIC_V4)
            with self.assertRaises(RecoveryError):
                _decode(sealed,plain,decoded,self.key)
