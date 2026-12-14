"""Fixed workload configuration and no automatic certificate enrollment."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from platform_core.context_store import ContextStore
from platform_core.native_content_service import load_config as load_human, prepare as prepare_human
from platform_core.native_deployment import DeploymentError
from platform_core.native_workload_service import load_config, prepare, _registered_store
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.workload_identity import WorkloadRegistry


class WorkloadServiceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for name in ("db-ca","client-ca","knowledge","promotion","ingest","oauth","cert","key","audit"):
            self.file(name,"fixture" if name!="audit" else "")
        self.obj={"version":1,"port":8766,"database":"fixture","host":"db.example","db_port":5432,
            "db_ca":str(self.root/"db-ca"),"client_ca":str(self.root/"client-ca"),
            "roles":{name:{"role":name+"_role","password_file":str(self.root/name)}
                for name in ("knowledge","promotion","ingest")},
            "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
            "client_id":"fixture","client_secret_file":str(self.root/"oauth"),"audience":"workload",
            "identities":[{"subject":"subject","tenant":"tenant","user":"worker"}],
            "certificate":str(self.root/"cert"),"key":str(self.root/"key"),
            "audit_path":str(self.root/"audit"),"monitor_interval":5}

    def file(self,name,value):
        path=self.root/name
        path.write_text(value)
        path.chmod(0o600)
        return path

    def config(self):
        return self.file("config",json.dumps(self.obj))

    def test_separate_listener_and_exact_inventory(self):
        config=load_config(self.config())
        self.assertIs(type(config.bindings),NativeServiceBindings)
        self.assertEqual({row[0] for row in config.roles},{"knowledge","promotion","ingest"})
        with self.assertRaises(DeploymentError):
            load_human(self.config())
        with self.assertRaises(DeploymentError):
            prepare_human(config)
        self.obj["roles"]["ingest"]["role"]="knowledge_role"
        with self.assertRaises(DeploymentError):
            load_config(self.config())
        self.obj["roles"]["ingest"]["role"]="ingest_role"
        self.obj["client_ca"]=self.obj["db_ca"]
        with self.assertRaises(DeploymentError):
            load_config(self.config())

    def test_registry_must_be_provisioned(self):
        path=self.root/"audit"
        with self.assertRaises(DeploymentError):
            _registered_store(path)
        registry=WorkloadRegistry(ContextStore(path))
        with self.assertRaises(DeploymentError):
            _registered_store(path)
        registry.provision("a"*64,"spiffe://fixture.example/worker","tenant","worker")
        self.assertEqual(_registered_store(path).path,str(path))
