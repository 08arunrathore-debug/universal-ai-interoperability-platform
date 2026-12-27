"""Private workflow launcher validation with no external services."""
from datetime import datetime, timedelta, timezone
import io
import ipaddress
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from platform_core.native_deployment import DeploymentError, NativeDeployment
from platform_core.native_workflow_launcher import load_config, main, prepare, _deployment


class WorkflowLauncherTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.obj={"version":1,"port":8770,"database":"fixture","host":"db.example","db_port":5432,
            "db_ca":self.file("db-ca"),"roles":{name:{"role":name+"_role","password_file":self.file(name)}
                for name in ("execution","outbox")},"certificate":self.file("cert"),"key":self.file("key"),
            "tenant":"tenant","worker":"worker","project":"project",
            "workflows":[{"workflow_id":"workflow","digest":"sha256:"+"a"*64}],
            "max_rounds":1,"interval_seconds":0.1,"monitor_interval":10,"probe_deadline":30,"schema_version":18}

    def file(self,name,body="fixture"):
        path=self.root/name
        path.write_text(body)
        path.chmod(0o600)
        return str(path)

    def config(self):
        return self.file("config",json.dumps(self.obj))

    def certificate(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"fixture")])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
            .not_valid_after(now+timedelta(hours=1)).add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
            .sign(key,hashes.SHA256()))
        Path(self.obj["certificate"]).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        Path(self.obj["key"]).write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

    def test_strict_scope_schema_and_digest(self):
        self.assertEqual(load_config(self.config()).schema_version,18)
        self.obj["schema_version"]=19
        config=load_config(self.config())
        self.assertEqual(config.pins[0].principal.user_id,"worker")
        self.assertIsNone(config.recovery_activation)
        self.obj["recovery_activation"]="a"*64
        self.assertEqual(load_config(self.config()).recovery_activation,"a"*64)
        self.obj["schema_version"]=18
        with self.assertRaises(DeploymentError):
            load_config(self.config())

    def test_strict_operational_preflight_requires_explicit_journal(self):
        self.assertFalse(load_config(self.config()).require_operational_preflight)
        self.obj["require_operational_preflight"]=True
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        self.assertTrue(load_config(self.config()).require_operational_preflight)
        self.certificate()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}):
            _,service=prepare(load_config(self.config()))
        self.assertTrue(service._require_operational_preflight)
        self.assertEqual(NativeWorkflowJournal(path).snapshot()["runs"],[])
        for invalid in (1,"true",None):
            self.obj["require_operational_preflight"]=invalid
            with self.assertRaises(DeploymentError):
                load_config(self.config())

    def test_project_claim_fence_is_explicit_and_passed_to_scheduler(self):
        self.assertFalse(load_config(self.config()).require_project_claim_fence)
        for invalid in (1,"true",None):
            self.obj["require_project_claim_fence"]=invalid
            with self.assertRaises(DeploymentError):
                load_config(self.config())
        self.obj["require_project_claim_fence"]=True
        self.certificate()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}):
            _,service=prepare(load_config(self.config()))
        self.assertTrue(service._supervisor.scheduler._require_project_claim_fence)

    def test_cross_host_supervision_requires_journal_and_project_fence(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        self.assertFalse(load_config(self.config()).require_cross_host_supervision)
        self.obj["require_cross_host_supervision"]=True
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj["history_file"]=self.file("guard-history","")
        journal=NativeWorkflowJournal.initialize(Path(self.obj["history_file"]))
        journal.upgrade(target_version=3)
        journal.upgrade(target_version=4)
        self.obj["require_project_claim_fence"]=True
        self.certificate()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}):
            _,service=prepare(load_config(self.config()))
        self.assertTrue(service._supervisor._require_cross_host_supervision)
        for value in (1,None,"true"):
            self.obj["require_cross_host_supervision"]=value
            with self.assertRaises(DeploymentError):
                load_config(self.config())

    def test_no_ambient_or_extra_configuration(self):
        for name,value in (("bind","0.0.0.0"),("owner","owner"),("provider","remote"),("workers",2),
                           ("auto_restart",True)):
            with self.subTest(name=name):
                self.obj[name]=value
                with self.assertRaises(DeploymentError):
                    load_config(self.config())
                del self.obj[name]
        for name,value in (("max_rounds",True),("max_rounds",61),("interval_seconds",float("nan")),
                           ("monitor_interval",0),("probe_deadline",61),("schema_version",20)):
            with self.subTest(name=name):
                original=self.obj[name]
                self.obj[name]=value
                with self.assertRaises(DeploymentError):
                    load_config(self.config())
                self.obj[name]=original
        with patch.dict("os.environ",{"PGOPTIONS":"fixture"},clear=True), self.assertRaises(DeploymentError):
            _deployment(load_config(self.config()))

    def test_invalid_inventory_pins_and_file_rejected(self):
        self.obj["roles"]["outbox"]["role"]="execution_role"
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj["roles"]["outbox"]["role"]="outbox_role"
        self.obj["workflows"]*=2
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj["workflows"].pop()
        self.obj["workflows"][0]["digest"]="unpinned"
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj["workflows"][0]["digest"]="sha256:"+"b"*64
        self.obj["key"]=self.obj["certificate"]
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        path=self.file("duplicate",'{"version":1,"version":1}')
        with self.assertRaises(DeploymentError):
            load_config(path)
        path=self.config()
        Path(path).chmod(0o644)
        with self.assertRaises(DeploymentError):
            load_config(path)

    def test_preflight_never_runs_and_private_tls_settings(self):
        self.certificate()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}) as verify:
            server,service=prepare(load_config(self.config()))
            self.assertEqual(server.host,"127.0.0.1")
            self.assertEqual(server.workers,1)
            self.assertFalse(server.reload)
            self.assertFalse(server.proxy_headers)
            self.assertEqual(server.lifespan,"on")
            self.assertEqual(server.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
            self.assertEqual(service.status()["steps_started"],0)
            self.assertIsNone(service.report())
            verify.assert_called_once()
            with patch("platform_core.native_workflow_launcher.uvicorn.Server") as run, \
                    patch("sys.stdout",new_callable=io.StringIO) as output:
                main(["check","--config",self.config()])
                run.assert_not_called()
                self.assertIn("no polling performed",output.getvalue())

    def test_preflight_denial_and_invalid_certificate(self):
        config=load_config(self.config())
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",side_effect=DeploymentError("denied")), \
                patch("platform_core.native_workflow_launcher.NativeWorkflowService") as service:
            with self.assertRaises(DeploymentError):
                prepare(config)
            service.assert_not_called()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}):
            with self.assertRaises(ValueError):
                prepare(config)


    def test_history_cli_and_check_does_not_write(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        with patch("sys.stdout",new_callable=io.StringIO):
            main(["init-history","--journal",path])
        self.obj["history_file"]=path
        self.certificate()
        before=Path(path).read_bytes()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}), \
                patch("sys.stdout",new_callable=io.StringIO):
            main(["check","--config",self.config()])
        self.assertEqual(Path(path).read_bytes(),before)
        with patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["history","--journal",path])
            self.assertEqual(json.loads(output.getvalue())["runs"],[])
        journal=NativeWorkflowJournal(path)
        run=journal.start("a"*64)
        with self.assertRaises(SystemExit):
            main(["acknowledge","--journal",path,"--run-id",run])
        journal.finish(run,dict(state="failed",workflow_count=1,rounds=1,steps_started=1,
            steps_finished=0,errors=1,in_flight=False,dispatch_enabled=False,
            outcomes=dict(idle=0,completed=0,claim_acquired=0,inspection_required=0)))
        with patch("sys.stdout",new_callable=io.StringIO):
            main(["acknowledge","--journal",path,"--run-id",run,"--confirm-inspected"])
        self.assertEqual(journal.snapshot()["pending_review"],0)
        self.assertEqual(journal.snapshot()["runs"][0]["state"],"failed")


    def test_reconcile_cli_does_not_prepare_listener(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        with patch.dict("os.environ",{},clear=True), \
                patch("platform_core.native_workflow_launcher.prepare") as listener, \
                patch("platform_core.native_workflow_launcher.reconcile_workflow_run",
                      return_value={"dispatch_enabled":False}) as reconcile, \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["reconcile","--config",self.config(),"--run-id","a"*32])
            listener.assert_not_called()
            reconcile.assert_called_once()
            self.assertEqual(json.loads(output.getvalue()),{"dispatch_enabled":False})

    def test_review_acknowledgement_cli_requires_consent_and_never_prepares_listener(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        args=["acknowledge-reviewed","--config",self.config(),"--run-id","a"*32,
              "--review-digest","b"*64]
        with self.assertRaises(SystemExit):
            main(args)
        with patch.dict("os.environ",{},clear=True), \
                patch("platform_core.native_workflow_launcher.prepare") as listener, \
                patch("platform_core.native_workflow_launcher.acknowledge_workflow_review",
                      return_value={"dispatch_enabled":False}) as acknowledge, \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(args+["--confirm-inspected"])
            listener.assert_not_called()
            self.assertEqual(acknowledge.call_args.kwargs,
                             {"expected_review_digest":"b"*64,"confirmed":True})
            self.assertEqual(json.loads(output.getvalue()),{"dispatch_enabled":False})

    def test_operational_preflight_no_listener_and_blocked_exit(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        args=["preflight","--config",self.config()]
        with patch.dict("os.environ",{},clear=True), \
                patch("platform_core.native_workflow_launcher.prepare") as listener, \
                patch("platform_core.native_workflow_launcher._check_server_certificate") as cert, \
                patch("platform_core.native_workflow_launcher.preflight_workflow_scope",
                      return_value={"preflight_passed":False,"blockers":["pending_journal_review"]}) as preflight, \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            with self.assertRaises(SystemExit) as failure:
                main(args)
            self.assertEqual(failure.exception.code,2)
            listener.assert_not_called()
            cert.assert_called_once()
            preflight.assert_called_once()
            self.assertEqual(json.loads(output.getvalue())["blockers"],["pending_journal_review"])

    def test_expected_preflight_digest_requires_strict_configuration(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        self.obj["expected_preflight_digest"]="a"*64
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj["require_operational_preflight"]=True
        for invalid in (None,True,"A"*64,"a"*63):
            self.obj["expected_preflight_digest"]=invalid
            with self.assertRaises(DeploymentError):
                load_config(self.config())
        self.obj["expected_preflight_digest"]="a"*64
        self.certificate()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}):
            config=load_config(self.config())
            self.assertEqual(config.expected_preflight_digest,"a"*64)
            _,service=prepare(config)
            self.assertEqual(service._expected_preflight_digest,"a"*64)

    def test_explicit_v3_journal_upgrade_cli(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        with patch("sys.stdout",new_callable=io.StringIO):
            main(["upgrade-history","--journal",path,"--target-version","3"])
        with NativeWorkflowJournal(path).preflight() as state:
            self.assertEqual(state["version"],3)
        with patch("sys.stdout",new_callable=io.StringIO):
            main(["upgrade-history","--journal",path,"--target-version","4"])
        with NativeWorkflowJournal(path).preflight() as state:
            self.assertEqual(state["version"],4)

    def test_strict_project_fence_forwarded_to_both_review_commands(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        self.obj["require_project_claim_fence"]=True
        with patch.dict("os.environ",{},clear=True), \
                patch("platform_core.native_workflow_launcher.prepare") as listener, \
                patch("platform_core.native_workflow_launcher.reconcile_workflow_run",
                      return_value={"dispatch_enabled":False}) as reconcile, \
                patch("platform_core.native_workflow_launcher.acknowledge_workflow_review",
                      return_value={"dispatch_enabled":False}) as acknowledge, \
                patch("sys.stdout",new_callable=io.StringIO):
            args=["--config",self.config(),"--run-id","a"*32]
            main(["reconcile",*args])
            main(["acknowledge-reviewed",*args,"--review-digest","b"*64,"--confirm-inspected"])
            self.assertEqual(reconcile.call_args.kwargs,{"require_project_claim_fence":True})
            self.assertEqual(acknowledge.call_args.kwargs,
                {"expected_review_digest":"b"*64,"confirmed":True,"require_project_claim_fence":True})
            listener.assert_not_called()


    def test_guarded_check_requires_policy_version_before_deployment(self):
        from platform_core.native_workflow_journal import NativeWorkflowJournal
        path=self.file("history.sqlite","")
        journal=NativeWorkflowJournal.initialize(path)
        self.obj["history_file"]=path
        self.obj["require_project_claim_fence"]=True
        self.certificate()
        for version in (2,3):
            if version==3:
                journal.upgrade(target_version=3)
            before=Path(path).read_bytes()
            with patch("platform_core.native_workflow_launcher._deployment") as deploy:
                with self.assertRaisesRegex(RuntimeError,"upgrade journal to version 4"):
                    prepare(load_config(self.config()))
                with self.assertRaises(SystemExit) as denied:
                    main(["check","--config",self.config()])
                self.assertEqual(denied.exception.code,2)
                deploy.assert_not_called()
            self.assertEqual(Path(path).read_bytes(),before)
        journal.upgrade(target_version=4)
        before=Path(path).read_bytes()
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeDeployment,"verify_runtime",return_value={"verified":True}), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["check","--config",self.config()])
            self.assertIn("no polling performed",output.getvalue())
        self.assertEqual(Path(path).read_bytes(),before)
