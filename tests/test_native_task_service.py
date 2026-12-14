"""Separate, strict task listener configuration without external services."""
import json
from pathlib import Path
import tempfile
import unittest

from platform_core.native_content_service import load_config as content_config
from platform_core.native_deployment import DeploymentError
from platform_core.native_task_service import load_config, prepare
from platform_core.native_workload_service import load_config as workload_config
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_workload_api import NativeServiceBindings


class TaskServiceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.obj={"version":1,"port":8770,"database":"fixture","host":"db.example","db_port":5432,
            "db_ca":self.file("db-ca"),"roles":{name:{"role":name+"_role","password_file":self.file(name)}
                for name in ("intent","execution","attempt","dispatch")},
            "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
            "client_id":"fixture","client_secret_file":self.file("oauth"),"audience":"task",
            "identities":[{"subject":"subject","tenant":"tenant","user":"user"}],
            "certificate":self.file("cert"),"key":self.file("key"),"audit_path":self.file("audit"),
            "monitor_interval":5}

    def file(self,name,body="fixture"):
        path=self.root/name
        path.write_text(body)
        path.chmod(0o600)
        return str(path)

    def config(self):
        return self.file("config",json.dumps(self.obj))

    def test_fixed_separate_listeners(self):
        human=load_config(self.config(),worker=False)
        self.assertIs(type(human.bindings),NativeHumanBindings)
        with self.assertRaises(DeploymentError):
            prepare(human,worker=True)
        with self.assertRaises(DeploymentError):
            content_config(self.config())
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=True)
        self.obj["client_ca"]=self.file("client-ca")
        worker=load_config(self.config(),worker=True)
        self.assertIs(type(worker.bindings),NativeServiceBindings)
        with self.assertRaises(DeploymentError):
            prepare(worker,worker=False)
        with self.assertRaises(DeploymentError):
            workload_config(self.config())
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=False)
        self.obj["roles"]["dispatch"]["role"]="attempt_role"
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=True)

    def test_no_provider_or_ambient_role_configuration(self):
        for name,value in (("local_client","arbitrary"),("model_endpoint","https://remote.example"),("owner","db_owner")):
            self.obj[name]=value
            with self.assertRaises(DeploymentError):
                load_config(self.config(),worker=False)
            del self.obj[name]
        del self.obj["roles"]["attempt"]
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=False)

    def test_explicit_accounting_schema_version(self):
        self.assertEqual(load_config(self.config(),worker=False).schema_version,18)
        for invalid in (True,False,17,20,"19",None):
            self.obj["schema_version"]=invalid
            with self.subTest(version=invalid), self.assertRaises(DeploymentError):
                load_config(self.config(),worker=False)
        self.obj["schema_version"]=19
        self.assertEqual(load_config(self.config(),worker=False).schema_version,19)
        self.obj["client_ca"]=self.file("client-ca")
        self.assertEqual(load_config(self.config(),worker=True).schema_version,19)
        with self.assertRaises(DeploymentError):
            workload_config(self.config())
