"""Private launch configuration tests; no lease or database activity."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from platform_core.native_deployment import DeploymentError, NativeDeployment
from platform_core.native_isolated_lease_launcher import load_config, _deployment, prepare, main
from platform_core.native_isolated_lease_service import NativeIsolatedLeaseService
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE


class LeaseLauncherTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.obj=dict(version=1,isolated=True,writers_fenced=True,candidate_digest=CANDIDATE.digest,
            mode="tasks",port=8777,database="fixture",host="db.example",db_port=5432,
            db_ca=self.file("ca"),roles={"execution":{"role":"execution","password_file":self.file("execution")}},
            certificate=self.file("cert"),key=self.file("key"),tenant="tenant",worker="worker",project="project",
            task_ids=["task"],max_rounds=1,interval_seconds=0.1,monitor_interval=5,probe_deadline=10)

    def file(self,name,value="fixture"):
        path=self.root/name
        path.write_text(value)
        path.chmod(0o600)
        return str(path)

    def config(self):
        return self.file("config",json.dumps(self.obj))

    def workflow(self):
        self.obj["mode"]="workflow"
        self.obj.pop("task_ids")
        self.obj["workflow"]={"workflow_id":"workflow","digest":"sha256:"+"a"*64}
        self.obj["roles"]["outbox"]={"role":"outbox","password_file":self.file("outbox")}

    def test_task_configuration_and_prepare_never_acquire(self):
        config=load_config(self.config())
        self.assertEqual(config.task_ids,("task",))
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeIsolatedLeaseService,"prepare_listener") as prepare_listener, \
                patch("platform_core.postgres_supervisor_lease_host.IsolatedSupervisorLeaseHost.acquire") as acquire:
            _,service=prepare(config)
            self.assertEqual(set(service.deployment.databases),{"execution"})
            self.assertEqual(service.status()["state"],"ready")
            prepare_listener.assert_called_once()
            acquire.assert_not_called()

    def test_workflow_requires_exact_roles_and_readonly_outbox(self):
        self.workflow()
        config=load_config(self.config())
        self.assertIsNone(config.task_ids)
        self.assertEqual(config.workflow_pin.workflow_id,"workflow")
        with patch.dict("os.environ",{},clear=True):
            deployment=_deployment(config)
        self.assertEqual(set(deployment.databases),{"execution","outbox"})
        with self.assertRaises(DeploymentError):
            with deployment.runtime_database("outbox").transaction():
                self.fail("outbox write permitted")
        self.obj["roles"]["outbox"]["role"]="execution"
        with self.assertRaises(DeploymentError):
            load_config(self.config())

    def test_rejects_wrong_pin_extra_fields_and_unsafe_paths(self):
        for field,value in (("isolated",1),("writers_fenced",False),("candidate_digest","wrong"),
                            ("task_ids",["task","task"]),("max_rounds",11),("interval_seconds",float("nan")),
                            ("port",True),("mode","other"),("owner_password","secret")):
            with self.subTest(field=field):
                baseline=self.obj.copy()
                self.obj[field]=value
                with self.assertRaises(DeploymentError):
                    load_config(self.config())
                self.obj=baseline
        path=self.config()
        Path(path).chmod(0o644)
        with self.assertRaises(DeploymentError):
            load_config(path)
        Path(path).chmod(0o600)
        self.obj["key"]=self.obj["certificate"]
        with self.assertRaises(DeploymentError):
            load_config(self.config())

    def test_workflow_cannot_mix_task_fields_or_invalid_digest(self):
        self.workflow()
        self.obj["task_ids"]=["task"]
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj.pop("task_ids")
        self.obj["workflow"]["digest"]="wrong"
        with self.assertRaises(DeploymentError):
            load_config(self.config())

    def test_ambient_postgres_and_check_command(self):
        config=load_config(self.config())
        with patch.dict("os.environ",{"PGSERVICE":"other"},clear=True):
            with self.assertRaises(DeploymentError):
                _deployment(config)
        with patch("platform_core.native_isolated_lease_launcher.prepare",return_value=(object(),object())) as prep, \
                patch("uvicorn.Server") as server,contextlib.redirect_stdout(io.StringIO()) as output:
            main(["check","--config",self.config()])
            self.assertIn("no lease acquired",output.getvalue())
            prep.assert_called_once()
            server.assert_not_called()

    def test_verify_full_factory_pins_host_database_and_role(self):
        config=load_config(self.config())
        with patch.dict("os.environ",{},clear=True):
            deployment=_deployment(config)
        connect=Mock()
        with patch.dict("sys.modules",{"psycopg":SimpleNamespace(connect=connect)}):
            deployment.runtime_database("execution")._base._connect()
            args=connect.call_args.kwargs
            self.assertEqual((args["host"],args["port"],args["dbname"],args["user"],args["sslmode"]),
                             ("db.example",5432,"fixture","execution","verify-full"))
            self.assertEqual(args["sslrootcert"],self.obj["db_ca"])

    def test_explicit_workflow_cohort_configuration(self):
        self.workflow()
        self.obj["mode"]="workflow_cohort"
        self.obj["workflows"]=[self.obj.pop("workflow"),
            {"workflow_id":"second","digest":"sha256:"+"b"*64}]
        config=load_config(self.config())
        self.assertIsNone(config.workflow_pin)
        self.assertEqual([p.workflow_id for p in config.workflow_pins],["workflow","second"])
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeIsolatedLeaseService,"prepare_listener"), \
                patch("platform_core.postgres_supervisor_lease_host.IsolatedSupervisorLeaseHost.acquire") as acquire:
            _,service=prepare(config)
            self.assertEqual(service._workflow_pins,config.workflow_pins)
            acquire.assert_not_called()
        good=self.obj["workflows"]
        for bad in ([],good*2,[good[0],dict(good[1],digest="wrong")],
                    [dict(good[0],project="other")],
                    [dict(good[0],workflow_id=f"graph-{i}") for i in range(33)]):
            self.obj["workflows"]=bad
            with self.assertRaises(DeploymentError):
                load_config(self.config())
        self.obj["workflows"]=good
        self.obj["workflow"]=good[0]
        with self.assertRaises(DeploymentError):
            load_config(self.config())

    def test_optional_idle_renewal_strict_boolean_and_preflight_no_write(self):
        self.assertFalse(load_config(self.config()).renew_between_rounds)
        for bad in (1,None,"true",[],{}):
            self.obj["renew_between_rounds"]=bad
            with self.assertRaises(DeploymentError):
                load_config(self.config())
        self.obj["renew_between_rounds"]=True
        config=load_config(self.config())
        self.assertTrue(config.renew_between_rounds)
        with patch.dict("os.environ",{},clear=True), \
                patch.object(NativeIsolatedLeaseService,"prepare_listener"), \
                patch("platform_core.postgres_supervisor_lease_host.IsolatedSupervisorLeaseHost.renew_idle") as renew:
            _,service=prepare(config)
            self.assertEqual(service.status()["idle_renewals"],0)
            renew.assert_not_called()
