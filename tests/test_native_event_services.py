"""Strict supervised outbox and one-shot consumer configuration."""
import json
from pathlib import Path
import tempfile
import unittest

from platform_core.native_deployment import DeploymentError
from platform_core.native_outbox_service import load_config, prepare
from platform_core.native_workload_service import load_config as load_workload
from platform_core.native_event_consumer_service import load_config as consumer_config
from platform_core.event_delivery import DeliveryUnavailable


class EventServicesTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)

    def file(self,name,body="fixture"):
        path=self.root/name
        path.write_text(body)
        path.chmod(0o600)
        return str(path)

    def test_outbox_exact_role_and_mtls(self):
        obj={"version":1,"port":8774,"database":"fixture","host":"db.example","db_port":5432,
            "db_ca":self.file("db-ca"),"client_ca":self.file("client-ca"),
            "roles":{"outbox":{"role":"outbox_role","password_file":self.file("outbox")}},
            "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
            "client_id":"fixture","client_secret_file":self.file("oauth"),"audience":"outbox",
            "identities":[{"subject":"worker","tenant":"tenant","user":"worker"}],
            "certificate":self.file("cert"),"key":self.file("key"),"audit_path":self.file("audit"),
            "monitor_interval":5}
        def config():
            return self.file("service.json",json.dumps(obj))
        self.assertEqual(load_config(config()).roles[0][0],"outbox")
        with self.assertRaises(DeploymentError):
            load_workload(config())
        obj["roles"]["dispatch"]={"role":"dispatch_role","password_file":self.file("dispatch")}
        with self.assertRaises(DeploymentError):
            load_config(config())
        del obj["roles"]["dispatch"]
        del obj["client_ca"]
        with self.assertRaises(DeploymentError):
            load_config(config())

    def test_consumer_fixed_origin_and_private_files(self):
        obj={"version":1,"origin":"https://127.0.0.1:8774","tenant":"tenant","project":"project",
            "inbox":self.file("inbox",""),"ca":self.file("ca"),"certificate":self.file("cert"),
            "key":self.file("key"),"token_file":self.file("token")}
        def config():
            return self.file("consumer.json",json.dumps(obj))
        self.assertEqual(consumer_config(config()).project,"project")
        for origin in ("http://127.0.0.1:8774","https://outside.example:8774","https://127.0.0.1:8774/path","https://127.0.0.1:80"):
            obj["origin"]=origin
            with self.assertRaises(DeliveryUnavailable):
                consumer_config(config())
        obj["origin"]="https://127.0.0.1:8774"
        obj["callback"]="https://outside.example"
        with self.assertRaises(DeliveryUnavailable):
            consumer_config(config())
        del obj["callback"]
        Path(obj["token_file"]).chmod(0o644)
        with self.assertRaises(DeliveryUnavailable):
            consumer_config(config())
