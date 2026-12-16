"""Real PostgreSQL three-schema fenced journal archive acceptance."""
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import Mock

from platform_core.context_store import AccessDenied
from platform_core.postgres_authenticated_invoice import _canonical, _sha
from platform_core.postgres_backup import _MAGIC_V9, _open_archive, _private_file
from platform_core.postgres_v20_fenced_journal_archive import (
    _archive_key, authenticate_fenced_journal_archive, backup_fenced_billing_journal,
)
from platform_core.recovery import RecoveryError


def verify_fenced_journal_archive(test,target,source,original_key,*,tools,pins,verified,reference,read_args):
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    test.assertEqual(target.target.database,"uai_ci_v20_journal_held")
    checkpoint=pins["checkpoint"]
    fence_checkpoint=pins["fence_checkpoint"]
    key=os.urandom(32)
    trust=dict(original_source=source,original_key=original_key,policy=pins["policy"],
        checkpoint=checkpoint,fence_checkpoint=fence_checkpoint,upgrade_policy=pins["upgrade_policy"])
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        destination=root/"fenced-journal.enc"
        args=dict(trust,manifest_key=pins["manifest_key"],tools=tools,writers_fenced=True,consent=True)
        def backup(path=destination,**changes):
            return backup_fenced_billing_journal(target,path,key,**dict(args,**changes))
        def authenticate(path=destination,archive_key=key,**changes):
            return authenticate_fenced_journal_archive(path,archive_key,**dict(trust,**changes))
        rejected=Mock()
        with test.assertRaises(AccessDenied):
            backup(tools=rejected,writers_fenced=False)
        with test.assertRaises(AccessDenied):
            backup(tools=rejected,consent=False)
        with test.assertRaises(RecoveryError):
            backup(tools=rejected,fence_checkpoint=dict(fence_checkpoint,manifest_sha256="0"*64))
        rejected.dump_fenced_journal.assert_not_called()
        test.assertFalse(destination.exists())
        result=backup()
        test.assertTrue(result["backed_up"])
        test.assertTrue(result["held"])
        test.assertFalse(result["restore_authorized"])
        test.assertFalse(result["release_authorized"])
        test.assertFalse(result["runtime_activated"])
        test.assertEqual(result["digest"],fence_checkpoint["manifest_sha256"])
        test.assertEqual(result["readback_digest"],_sha(_canonical(verified)))
        test.assertEqual(result["fence_checkpoint_digest"],_sha(_canonical(fence_checkpoint)))
        original=destination.read_bytes()
        test.assertEqual(original[:8],_MAGIC_V9)
        with test.assertRaises(RecoveryError):
            backup()
        test.assertEqual(destination.read_bytes(),original)
        inspected=authenticate()
        test.assertTrue(inspected["authenticated"])
        test.assertFalse(inspected["restore_authorized"])
        test.assertEqual(inspected["sequence_next"],fence_checkpoint["sequence_next"])
        with test.assertRaises(RecoveryError):
            authenticate(archive_key=b"x"*32)
        with test.assertRaises(RecoveryError):
            authenticate(original_key=b"x"*32)
        with test.assertRaises(RecoveryError):
            authenticate(fence_checkpoint=dict(fence_checkpoint,fence_sha256="0"*64))
        corrupt=_private_file(root/"corrupt.enc")
        corrupt.write_bytes(original[:-1]+bytes([original[-1]^1]))
        with test.assertRaises(RecoveryError):
            authenticate(corrupt)
        plain=_private_file(root/"plain")
        archive=_private_file(root/"archive")
        metadata=_open_archive(destination,plain,archive,_archive_key(key),magic=_MAGIC_V9)
        test.assertEqual(metadata,{k:result[k] for k in metadata})
        with archive.open("rb") as stream:
            toc=subprocess.run(["docker","exec","-i","uai-postgres-ci","pg_restore","--list"],
                stdin=stream,capture_output=True,text=True,check=True,timeout=60).stdout
        for schema,table in (
                ("uai_persistence","billing_invoice_imports"),
                ("uai_persistence","billing_evidence_bundles"),
                ("uai_persistence","billing_settlement_decisions"),
                ("uai_persistence","billing_settled_usage"),
                ("uai_billing_v20_write","receipt"),
                ("uai_billing_v20_write","settlement_receipt"),
                ("uai_billing_v20_write","operation_journal"),
                ("uai_recovery_fence","historical_projects"),
                ("uai_recovery_fence","release_receipt")):
            test.assertTrue(any("TABLE DATA "+schema+" "+table+" " in line for line in toc.splitlines()),
                "missing fenced archive table data: "+schema+"."+table)
        test.assertNotIn("SCHEMA - uai_recovery_hold ",toc)
        changed=Mock()
        def drift(db,output):
            tools.dump_fenced_journal(db,output)
            with target.transaction() as conn:
                conn.execute("GRANT USAGE ON SCHEMA uai_recovery_hold TO PUBLIC")
        changed.dump_fenced_journal.side_effect=drift
        rejected_path=root/"changed.enc"
        try:
            with test.assertRaises(RecoveryError):
                backup(rejected_path,tools=changed)
            test.assertFalse(rejected_path.exists())
            changed.dump_fenced_journal.assert_called_once()
        finally:
            with target.transaction() as conn:
                conn.execute("REVOKE USAGE ON SCHEMA uai_recovery_hold FROM PUBLIC")
        from platform_core.postgres_v20_fenced_journal_readback import read_fenced_billing_journal
        test.assertEqual(read_fenced_billing_journal(target,source,original_key,**pins),verified)
        from native_v20_fenced_journal_restore_rehearsal import verify_fenced_journal_restore
        verify_fenced_journal_restore(test,target,destination,key,corrupt=corrupt,
            tools=tools,trust=trust,pins=pins,metadata=metadata,reference=reference,read_args=read_args)
    print("Native v20 fenced journal archive: authenticated three-schema dump, wrong keys, corruption, nonoverwrite and hold drift verified")
