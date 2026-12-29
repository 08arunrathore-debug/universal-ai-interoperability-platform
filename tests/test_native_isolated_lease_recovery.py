"""Private operator reviewed recovery configuration and command boundaries."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from platform_core.context_store import Principal
from platform_core.native_deployment import DeploymentError, NativeDeployment, NativeEndpoint
from platform_core.native_isolated_lease_recovery import NativeIsolatedLeaseReviewer, load_config, prepare, main
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE


class RecoveryConsoleTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.obj=dict(version=1,isolated=True,writers_fenced=True,candidate_digest=CANDIDATE.digest,
            database="fixture",host="db.example",db_port=5432,db_ca=self.file("ca"),
            execution_role="execution",password_file=self.file("password"),tenant="tenant",
            reviewer="reviewer",worker="worker",project="project")

    def file(self,name,value="fixture"):
        path=self.root/name
        path.write_text(value)
        path.chmod(0o600)
        return str(path)

    def config(self):
        return self.file("config",json.dumps(self.obj))

    def test_strict_config_and_no_worker_impersonation(self):
        config=load_config(self.config())
        self.assertEqual(config.reviewer,Principal("tenant","reviewer"))
        for field,value in (("reviewer","worker"),("isolated",1),("writers_fenced",False),
                            ("candidate_digest","wrong"),("owner_password","secret"),("db_port",True),
                            ("password_file",self.obj["db_ca"])):
            original=self.obj.copy()
            self.obj[field]=value
            with self.subTest(field=field),self.assertRaises(DeploymentError):
                load_config(self.config())
            self.obj=original
        path=self.config()
        Path(path).chmod(0o644)
        with self.assertRaises(DeploymentError):
            load_config(path)

    def test_preparation_checks_exact_profile_and_tls(self):
        config=load_config(self.config())
        with patch.dict("os.environ",{"PGSERVICE":"other"},clear=True):
            with self.assertRaises(DeploymentError):
                prepare(config)
        with patch.dict("os.environ",{},clear=True),patch.object(NativeDeployment,"verify_runtime") as verified:
            prepare(config)
        verified.assert_called_once()
        # Inspect the actual wrapped connection factory at the native boundary.
        with patch.dict("os.environ",{},clear=True),patch.object(NativeDeployment,"verify_runtime"), \
                patch("platform_core.native_isolated_lease_recovery.PostgresSupervisorLeaseCandidate") as candidate:
            prepare(config)
            human=candidate.call_args.args[0]
            self.assertEqual(human._principal,config.reviewer)
            connect=Mock()
            with patch.dict("sys.modules",{"psycopg":SimpleNamespace(connect=connect)}):
                human._base._base._connect()
            kwargs=connect.call_args.kwargs
            self.assertEqual((kwargs["host"],kwargs["port"],kwargs["dbname"],kwargs["user"],kwargs["sslmode"]),
                             ("db.example",5432,"fixture","execution","verify-full"))
            self.assertEqual(kwargs["sslrootcert"],self.obj["db_ca"])

    def test_review_only_profile_and_explicit_scope(self):
        db=PostgresDatabase(PostgresTarget("fixture","execution"),lambda:None)
        endpoint=NativeEndpoint("db.example")
        normal=NativeDeployment(endpoint,{"execution":db})
        actor=Principal("tenant","reviewer")
        with self.assertRaises(ValueError):
            NativeIsolatedLeaseReviewer(normal,actor,"project","worker")
        deployment=NativeDeployment(endpoint,{"execution":db},isolated_lease=True,
                                    isolated_lease_digest=CANDIDATE.digest)
        with self.assertRaises(ValueError):
            NativeIsolatedLeaseReviewer(deployment,actor,"project","reviewer")
        with patch("platform_core.native_isolated_lease_recovery.PostgresSupervisorLeaseCandidate") as candidate:
            console=NativeIsolatedLeaseReviewer(deployment,actor,"project","worker")
            console.preview()
            candidate.return_value.preview_recovery.assert_called_once_with(actor,"project","worker")
            candidate.return_value.recover_reviewed.assert_not_called()
            console.recover(expected_generation=1,expected_review_digest="sha256:"+"a"*64,consent=True)
            candidate.return_value.recover_reviewed.assert_called_once_with(actor,"project","worker",
                expected_generation=1,expected_review_digest="sha256:"+"a"*64,consent=True)

    def test_cli_preview_and_confirm_requires_consent_and_no_retry(self):
        digest="sha256:"+"a"*64
        console=Mock()
        console.preview.return_value=dict(state="expired",generation=1,review_digest=digest,dispatch_enabled=False)
        with patch("platform_core.native_isolated_lease_recovery.prepare",return_value=console), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            main(["preview","--config",self.config()])
            self.assertEqual(json.loads(output.getvalue())["review_digest"],digest)
            console.recover.assert_not_called()
        args=["recover","--config",self.config(),"--generation","1","--review-digest",digest]
        with patch("platform_core.native_isolated_lease_recovery.prepare",return_value=console), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(args)
            console.recover.assert_not_called()
            console.recover.side_effect=RuntimeError("private failure")
            with self.assertRaises(SystemExit):
                main(args+["--confirm-reviewed"])
        console.recover.assert_called_once_with(expected_generation=1,expected_review_digest=digest,consent=True)
