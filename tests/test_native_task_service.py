"""Separate, strict task listener configuration without external services."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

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

    def test_claim_fence_is_worker_only_and_strict_boolean(self):
        human=load_config(self.config(),worker=False)
        self.assertFalse(human.require_project_claim_fence)
        self.obj["require_project_claim_fence"]=False
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=False)
        self.obj["client_ca"]=self.file("client-ca")
        for invalid in (1,"true",None,[],{}):
            self.obj["require_project_claim_fence"]=invalid
            with self.assertRaises(DeploymentError):
                load_config(self.config(),worker=True)
        self.obj["require_project_claim_fence"]=True
        config=load_config(self.config(),worker=True)
        self.assertTrue(config.require_project_claim_fence)
        with self.assertRaises(DeploymentError):
            prepare(replace(human,require_project_claim_fence=True),worker=False)
        with self.assertRaises(DeploymentError):
            prepare(replace(config,require_project_claim_fence=1),worker=True)
        self.obj["require_project_claim_fence"]=False
        self.assertFalse(load_config(self.config(),worker=True).require_project_claim_fence)
        del self.obj["require_project_claim_fence"]
        self.assertFalse(load_config(self.config(),worker=True).require_project_claim_fence)

    def test_claim_next_requires_explicit_fenced_worker(self):
        human=load_config(self.config(),worker=False)
        self.assertFalse(human.enable_task_claim_next)
        self.obj["enable_task_claim_next"]=True
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=False)
        self.obj["client_ca"]=self.file("client-ca")
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=True)
        self.obj["require_project_claim_fence"]=True
        for invalid in (1,"true",None,[],{}):
            self.obj["enable_task_claim_next"]=invalid
            with self.assertRaises(DeploymentError):
                load_config(self.config(),worker=True)
        self.obj["enable_task_claim_next"]=True
        worker=load_config(self.config(),worker=True)
        self.assertTrue(worker.enable_task_claim_next)
        with self.assertRaises(DeploymentError):
            prepare(replace(worker,require_project_claim_fence=False),worker=True)
        with self.assertRaises(DeploymentError):
            prepare(replace(human,enable_task_claim_next=True),worker=False)

    def test_claim_fence_forwarded_to_worker_factory(self):
        self.obj["client_ca"]=self.file("client-ca")
        for enabled in (False,True):
            self.obj["require_project_claim_fence"]=enabled
            self.obj["enable_task_claim_next"]=enabled
            config=load_config(self.config(),worker=True)
            with patch("platform_core.native_task_service.uvicorn.__version__","0.55.0"), \
                    patch("platform_core.native_task_service.build_deployment") as deployment, \
                    patch("platform_core.native_task_service._check_server_certificate"), \
                    patch("platform_core.native_task_service._registered_store"), \
                    patch("platform_core.native_task_service.WorkloadRegistry"), \
                    patch("platform_core.native_task_service.create_postgres_task_app") as factory, \
                    patch("platform_core.native_task_service.guard_native_listener"), \
                    patch("platform_core.native_task_service.uvicorn.Config") as server:
                server.return_value.ssl=MagicMock()
                prepare(config,worker=True)
                self.assertIs(factory.call_args.kwargs["require_project_claim_fence"],enabled)
                self.assertIs(factory.call_args.kwargs["enable_task_claim_next"],enabled)
                deployment.return_value.verify_runtime.assert_called_once()

    def test_claim_fence_rejected_by_other_service_profiles(self):
        self.obj["require_project_claim_fence"]=True
        self.obj["roles"]={name:{"role":name+"_role","password_file":self.file(name)}
                for name in ("context","document")}
        with self.assertRaises(DeploymentError):
            content_config(self.config())
        self.obj["client_ca"]=self.file("client-ca")
        self.obj["roles"]={name:{"role":name+"_role","password_file":self.file(name)}
                for name in ("knowledge","promotion","ingest")}
        with self.assertRaises(DeploymentError):
            workload_config(self.config())


    def test_a2a_fixed_two_roles_and_tls_listener(self):
        import ssl
        from platform_core.native_a2a_service import load_config as a2a_config, prepare as a2a_prepare
        self.obj["client_ca"]=self.file("client-ca")
        self.obj["audience"]="https://127.0.0.1:8770/a2a"
        with self.assertRaises(DeploymentError):
            a2a_config(self.config())
        self.obj["roles"]={name:self.obj["roles"][name] for name in ("intent","attempt")}
        config=a2a_config(self.config())
        self.assertIs(type(config.bindings),NativeServiceBindings)
        self.assertEqual({row[0] for row in config.roles},{"intent","attempt"})
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=True)
        self.obj["audience"]="incorrect"
        with self.assertRaises(DeploymentError):
            a2a_config(self.config())
        with patch("platform_core.native_a2a_service.uvicorn.__version__","0.55.0"), \
                patch("platform_core.native_a2a_service.build_deployment") as deployment, \
                patch("platform_core.native_a2a_service._check_server_certificate"), \
                patch("platform_core.native_a2a_service._registered_store"), \
                patch("platform_core.native_a2a_service.WorkloadRegistry"), \
                patch("platform_core.native_a2a_service.create_postgres_a2a_app") as factory, \
                patch("platform_core.native_a2a_service.guard_native_listener") as guard, \
                patch("platform_core.native_a2a_service.uvicorn.Config") as server:
            server.return_value.ssl=MagicMock()
            a2a_prepare(config,project_id="p",agent_id="agent",capabilities=["text.generate"])
            self.assertEqual(factory.call_args.kwargs["public_url"],"https://127.0.0.1:8770/a2a")
            self.assertEqual(server.call_args.kwargs["ssl_cert_reqs"],ssl.CERT_REQUIRED)
            self.assertFalse(server.call_args.kwargs["proxy_headers"])
            self.assertEqual(server.return_value.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
            deployment.return_value.verify_runtime.assert_called_once()
            guard.assert_called_once()

    def test_n8n_fixed_intent_role_and_tls_listener(self):
        import ssl
        from platform_core.native_n8n_service import load_config as n8n_config, prepare as n8n_prepare
        self.obj["client_ca"]=self.file("client-ca")
        self.obj["audience"]="https://127.0.0.1:8770/n8n/events"
        with self.assertRaises(DeploymentError):
            n8n_config(self.config())
        self.obj["roles"]={"intent":self.obj["roles"]["intent"]}
        config=n8n_config(self.config())
        self.assertIs(type(config.bindings),NativeServiceBindings)
        self.assertEqual([row[0] for row in config.roles],["intent"])
        with self.assertRaises(DeploymentError):
            load_config(self.config(),worker=True)
        self.obj["audience"]="incorrect"
        with self.assertRaises(DeploymentError):
            n8n_config(self.config())
        with patch("platform_core.native_n8n_service.uvicorn.__version__","0.55.0"), \
                patch("platform_core.native_n8n_service.build_deployment") as deployment, \
                patch("platform_core.native_n8n_service._check_server_certificate"), \
                patch("platform_core.native_n8n_service._registered_store"), \
                patch("platform_core.native_n8n_service.WorkloadRegistry"), \
                patch("platform_core.native_n8n_service.create_postgres_n8n_app") as factory, \
                patch("platform_core.native_n8n_service.guard_native_listener") as guard, \
                patch("platform_core.native_n8n_service.uvicorn.Config") as server:
            server.return_value.ssl=MagicMock()
            n8n_prepare(config,project_id="p",agent_id="agent",capabilities=["text.generate"],signing_key=b"a"*32)
            self.assertEqual(factory.call_args.kwargs["signing_key"],b"a"*32)
            self.assertEqual(server.call_args.kwargs["ssl_cert_reqs"],ssl.CERT_REQUIRED)
            self.assertFalse(server.call_args.kwargs["proxy_headers"])
            self.assertEqual(server.return_value.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
            deployment.return_value.verify_runtime.assert_called_once()
            guard.assert_called_once()
