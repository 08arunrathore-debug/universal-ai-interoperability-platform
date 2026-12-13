"""Fast regression checks for fresh held-restore release prerequisites."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from platform_core.postgres_fence_backup import FenceManifest
from platform_core.postgres_held_recovery_release import release_held, _fresh_receipt
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.recovery import RecoveryError


class HeldReleaseTests(unittest.TestCase):
    def setUp(self):
        self.connect=Mock(side_effect=AssertionError("must not connect"))
        self.held=PostgresDatabase(PostgresTarget("held","owner"),self.connect)
        self.reference=PostgresDatabase(PostgresTarget("reference","owner"),self.connect)
        self.manifest=FenceManifest(RecoveryManifest(18,16,"a"*64),"b"*64)
        self.evidence=ReleaseEvidence("operator","reviewer","c"*64,"d"*64,"e"*64)
        self.key=b"k"*32

    def test_invalid_inputs_rejected_before_connecting(self):
        for kwargs in (
            {"consent":False},{"isolated":False},{"source_database":"held"},
            {"source_database":"reference"},{"max_rows":0},{"max_rows":True},
        ):
            inputs={"source_database":"source","isolated":True,"consent":True}
            inputs.update(kwargs)
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                release_held(self.held,self.reference,self.manifest,self.key,self.evidence,**inputs)
        self.connect.assert_not_called()

    def test_invalid_manifest_rejected_before_connecting(self):
        for manifest in (
            replace(self.manifest,fence_digest="bad"),
            replace(self.manifest,platform=RecoveryManifest(17,16,"a"*64)),
            replace(self.manifest,platform=RecoveryManifest(18,16,"bad")),
        ):
            with self.subTest(manifest=manifest),self.assertRaises(ValueError):
                release_held(self.held,self.reference,manifest,self.key,self.evidence,
                    source_database="source",isolated=True,consent=True)
        self.connect.assert_not_called()

    def test_fresh_receipt_bound_to_target_and_prior_receipt(self):
        conn=Mock()
        conn.execute.return_value.fetchone.return_value=("1"*64,"old-op","old-reviewer","2"*64,"3"*64,"4"*64)
        def receipt(target):
            return _fresh_receipt(conn,self.evidence,self.manifest,"source",target,self.key)
        first=receipt("held")
        self.assertEqual(len(first),64)
        self.assertNotEqual(first,receipt("different"))
        conn.execute.return_value.fetchone.return_value=("5"*64,"old-op","old-reviewer","2"*64,"3"*64,"4"*64)
        self.assertNotEqual(first,receipt("held"))

    def test_each_prior_evidence_digest_is_rejected(self):
        conn=Mock()
        conn.execute.return_value.fetchone.return_value=("1"*64,"old-op","old-reviewer","2"*64,"3"*64,"4"*64)
        for field,digest in (
            ("old_hosts_fenced","2"*64),("external_effects_reconciled","3"*64),
            ("identity_and_credentials_rotated","4"*64),
        ):
            evidence=replace(self.evidence,**{field:digest})
            with self.subTest(field=field),self.assertRaisesRegex(RecoveryError,"fresh target-specific"):
                _fresh_receipt(conn,evidence,self.manifest,"source","held",self.key)
