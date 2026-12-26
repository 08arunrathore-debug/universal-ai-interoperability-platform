"""Strict private configuration, fixed role wiring and no ambient overrides."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from platform_core.native_content_service import load_config, build_deployment
from platform_core.native_deployment import DeploymentError


class ContentServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.root.chmod(0o700)
        for name in ("ca","context-pass","document-pass","client-secret","cert","key","audit"):
            self.file(name,"fixture")
        self.obj={"version":1,"port":8765,"database":"fixture","host":"db.example","db_port":5432,
            "db_ca":str(self.root/"ca"),"roles":{
                "context":{"role":"context_role","password_file":str(self.root/"context-pass")},
                "document":{"role":"document_role","password_file":str(self.root/"document-pass")}},
            "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
            "client_id":"fixture","client_secret_file":str(self.root/"client-secret"),"audience":"native",
            "identities":[{"subject":"subject","tenant":"tenant","user":"user"}],
            "certificate":str(self.root/"cert"),"key":str(self.root/"key"),
            "audit_path":str(self.root/"audit"),"monitor_interval":5}

    def file(self,name,content):
        p=self.root/name
        p.write_text(content)
        p.chmod(0o600)
        return p

    def load(self):
        return load_config(self.file("config",json.dumps(self.obj)))

    def test_fixed_target_configuration(self):
        config=self.load()
        with patch.dict(os.environ,{},clear=True):
            deployment=build_deployment(config)
        self.assertEqual(set(deployment.databases),{"context","document"})
        self.assertEqual(deployment.runtime_database("context").target.role,"context_role")
        self.assertEqual(deployment.runtime_database("document").target.role,"document_role")
        with patch.dict(os.environ,{"PGHOSTADDR":"127.0.0.1"},clear=True):
            with self.assertRaises(DeploymentError):
                build_deployment(config)

    def test_explicit_knowledge_workspace_role_pair(self):
        for name in ("knowledge","promotion"):
            self.obj["roles"][name]={"role":name+"_role","password_file":str(self.file(name+"-pass","fixture"))}
            if name=="knowledge":
                with self.assertRaises(DeploymentError):
                    self.load()
        config=self.load()
        with patch.dict(os.environ,{},clear=True):
            deployment=build_deployment(config)
        self.assertEqual(set(deployment.databases),{"context","document","knowledge","promotion"})
        self.obj["roles"]["promotion"]["role"]="knowledge_role"
        with self.assertRaises(DeploymentError):
            self.load()

    def test_invalid_configuration_and_paths(self):
        for key,value in (("port",80),("monitor_interval",True),("host","a,b"),
                ("issuer","http://issuer.example"),("audit_path",str(self.root/"key"))):
            previous=self.obj[key]
            self.obj[key]=value
            with self.assertRaises(DeploymentError):
                self.load()
            self.obj[key]=previous
        self.obj["bind"]="0.0.0.0"
        with self.assertRaises(DeploymentError):
            self.load()
        del self.obj["bind"]
        self.obj["roles"]["document"]["role"]="context_role"
        with self.assertRaises(DeploymentError):
            self.load()
        self.obj["roles"]["document"]["role"]="document_role"
        (self.root/"key").chmod(0o644)
        with self.assertRaises(DeploymentError):
            self.load()
        (self.root/"key").chmod(0o600)
        self.obj["identities"]*=2
        with self.assertRaises(DeploymentError):
            self.load()

    def test_duplicate_json_fields_rejected(self):
        with self.assertRaises(DeploymentError):
            load_config(self.file("config",'{"version":1,"version":1}'))

    def test_explicit_native_schema_version(self):
        self.assertEqual(self.load().schema_version,18)
        self.obj["schema_version"]=19
        config=self.load()
        self.assertEqual(config.schema_version,19)
        with patch.dict(os.environ,{},clear=True):
            self.assertEqual(build_deployment(config).schema_version,19)
        for invalid in (True,False,17,20,"19",None):
            self.obj["schema_version"]=invalid
            with self.subTest(version=invalid), self.assertRaises(DeploymentError):
                self.load()

    def test_recovery_activation_requires_explicit_v19_and_digest(self):
        self.obj["recovery_activation"]="a"*64
        with self.assertRaises(DeploymentError):
            self.load()
        self.obj["schema_version"]=19
        config=self.load()
        with patch.dict(os.environ,{},clear=True):
            self.assertEqual(build_deployment(config).recovery_activation,"a"*64)
        for invalid in ("invalid",True,None,"A"*64):
            self.obj["recovery_activation"]=invalid
            with self.assertRaises(DeploymentError):
                self.load()


    def test_operations_opt_in_is_management_only(self):
        from platform_core.native_management_dashboard_service import load_config as management_config
        from platform_core.context_store import Principal
        self.obj["roles"]={"management-dashboard":{"role":"dashboard_role",
            "password_file":str(self.root/"context-pass")}}
        path=self.file("snapshot","{}")
        self.obj["monitor_snapshot"]=str(path)
        self.obj["monitor_operators"]=["subject"]
        def load():
            return management_config(self.file("config",json.dumps(self.obj)))
        config=load()
        self.assertEqual(config.monitor_snapshot,path)
        self.assertEqual(config.monitor_operators,frozenset((Principal("tenant","user"),)))
        for invalid in ([],["unmapped"],["subject","subject"],"subject"):
            self.obj["monitor_operators"]=invalid
            with self.assertRaises(DeploymentError):
                load()
        self.obj["monitor_operators"]=["subject"]
        self.obj["monitor_snapshot"]=str(self.root/"audit")
        with self.assertRaises(DeploymentError):
            load()
        self.obj["monitor_snapshot"]=str(path)
        self.obj["roles"]={"context":{"role":"context_role","password_file":str(self.root/"context-pass")},
                           "document":{"role":"document_role","password_file":str(self.root/"document-pass")}}
        with self.assertRaises(DeploymentError):
            self.load()
