"""Disposable PostgreSQL journal archive acceptance; no recovery release."""
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import Mock

from platform_core.context_store import AccessDenied
from platform_core.postgres_authenticated_invoice import _canonical, _sha
from platform_core.postgres_backup import _MAGIC_V8, _open_archive, _private_file
from platform_core.postgres_v20_journal_archive import (
    _archive_key, authenticate_journal_archive, backup_billing_journal,
)
from platform_core.postgres_v20_journal_readback import read_billing_journal
from platform_core.recovery import RecoveryError


def verify_journal_archive(test,database,*,read_args,verified,tools):
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    test.assertEqual(database.target.database,"uai_ci_v19_reference")
    checkpoint=read_args["checkpoint"]
    policy=read_args["upgrade_policy"]
    trust={k:v for k,v in read_args.items() if k!="isolated"}
    key=os.urandom(32)
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        path=root/"journal.enc"
        args=dict(trust,tools=tools,writers_fenced=True)
        def backup(destination=path,**changes):
            return backup_billing_journal(database,destination,key,**dict(args,**changes))
        def authenticate(source=path,archive_key=key,cp=checkpoint):
            return authenticate_journal_archive(source,archive_key,checkpoint=cp,upgrade_policy=policy)
        rejected=Mock()
        with test.assertRaises(AccessDenied):
            backup(tools=rejected,writers_fenced=False)
        with test.assertRaises(RecoveryError):
            backup(tools=rejected,checkpoint=dict(checkpoint,tip_sha256="0"*64))
        rejected.dump_journal.assert_not_called()
        test.assertFalse(path.exists())
        result=backup()
        test.assertTrue(result["backed_up"])
        test.assertFalse(result["restore_authorized"])
        test.assertFalse(result["runtime_activated"])
        test.assertEqual(result["readback_digest"],_sha(_canonical(verified)))
        test.assertEqual(result["checkpoint_digest"],_sha(_canonical(checkpoint)))
        test.assertEqual(path.read_bytes()[:8],_MAGIC_V8)
        original=path.read_bytes()
        with test.assertRaises(RecoveryError):
            backup()
        test.assertEqual(path.read_bytes(),original)
        inspected=authenticate()
        test.assertTrue(inspected["authenticated"])
        test.assertEqual(inspected["digest"],checkpoint["manifest_sha256"])
        with test.assertRaises(RecoveryError):
            authenticate(archive_key=b"x"*32)
        with test.assertRaises(RecoveryError):
            authenticate(cp=dict(checkpoint,tip_sha256="0"*64))
        corrupt=_private_file(root/"corrupt.enc")
        corrupt.write_bytes(original[:-1]+bytes([original[-1]^1]))
        with test.assertRaises(RecoveryError):
            authenticate(source=corrupt)
        plain=_private_file(root/"plain")
        archive=_private_file(root/"archive")
        metadata=_open_archive(path,plain,archive,_archive_key(key),magic=_MAGIC_V8)
        test.assertEqual(metadata,{k:result[k] for k in metadata})
        # Inspect the actual pg_dump table-of-contents, not the encrypted
        # payload alone. No data or raw invoice evidence is printed.
        with archive.open("rb") as source:
            toc=subprocess.run(["docker","exec","-i","uai-postgres-ci","pg_restore","--list"],
                stdin=source,capture_output=True,text=True,check=True,timeout=60).stdout
        for namespace,table in (
                ("uai_persistence","billing_invoice_imports"),
                ("uai_persistence","billing_evidence_bundles"),
                ("uai_persistence","billing_settlement_decisions"),
                ("uai_persistence","billing_settled_usage"),
                ("uai_billing_v20_write","receipt"),
                ("uai_billing_v20_write","settlement_receipt"),
                ("uai_billing_v20_write","operation_journal")):
            test.assertTrue(any("TABLE DATA "+namespace+" "+table+" " in line for line in toc.splitlines()),
                "missing archive table data: "+namespace+"."+table)
        # Simulate an intervening owner change to an otherwise valid source.
        # Never publish when the independent post-dump verification fails.
        changed=Mock()
        with database.transaction(read_only=True) as conn:
            summary=conn.execute("SELECT result_json FROM uai_billing_v20_write.operation_journal WHERE ordinal=1").fetchone()[0]
        def drift(target,output):
            tools.dump_journal(target,output)
            with database.transaction() as conn:
                conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=1",
                    ('{"changed":true}',))
        changed.dump_journal.side_effect=drift
        rejected_path=root/"changed.enc"
        try:
            with test.assertRaises(RecoveryError):
                backup(rejected_path,tools=changed)
            test.assertFalse(rejected_path.exists())
            changed.dump_journal.assert_called_once()
        finally:
            with database.transaction() as conn:
                conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=1",(summary,))
        test.assertEqual(read_billing_journal(database,**read_args),verified)
        from native_v20_journal_restore_rehearsal import verify_journal_restore
        verify_journal_restore(test,database,path,key,checkpoint=checkpoint,policy=policy,
            manifest_key=read_args["manifest_key"],tools=tools,metadata=metadata,read_args=read_args)
    print("Native v20 journal archive: actual two-schema dump, authenticated checkpoint, wrong key, tamper, nonoverwrite and source drift verified")
