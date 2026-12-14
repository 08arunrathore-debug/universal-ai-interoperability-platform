"""Private pinned broker configuration; no live network or database."""
import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from platform_core.credential_broker import CredentialUnavailable
from platform_core.native_action_service import load_broker_config, ReferencePolicy
from platform_core.native_deployment import DeploymentError


class ActionServiceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.obj={"version":1,"prefix":"uaip","bindings":[{
            "tenant":"tenant","project":"project","kind":"github.create","binding_id":"github",
            "connector":"github","destination":"owner/repo","config_digest":"a"*64}]}

    def file(self,name,body):
        p=self.root/name
        p.write_text(body)
        p.chmod(0o600)
        return p

    def load(self,worker=False):
        return load_broker_config(self.file("broker.json",json.dumps(self.obj)),worker=worker)

    def test_human_has_reference_validation_only(self):
        config=self.load()
        policy=config.providers["vault"]
        self.assertIs(type(policy),ReferencePolicy)
        policy.validate_reference("uaip/github")
        with self.assertRaises(ValueError):
            policy.validate_reference("elsewhere/github")
        with self.assertRaises(CredentialUnavailable):
            asyncio.run(policy.read("uaip/github"))
        with self.assertRaises(DeploymentError):
            self.load(worker=True)
        self.obj["vault"]={}
        with self.assertRaises(DeploymentError):
            self.load()

    def test_pinned_connector_inventory(self):
        self.obj["bindings"]*=2
        with self.assertRaises(DeploymentError):
            self.load()
        self.obj["bindings"]=self.obj["bindings"][:1]
        row=self.obj["bindings"][0]
        row["config_digest"]="invalid"
        with self.assertRaises(DeploymentError):
            self.load()
        row["config_digest"]="a"*64
        row["connector"]="n8n"
        row["destination"]="http://127.0.0.1/webhook/fixture"
        with self.assertRaises(DeploymentError):
            self.load()
        row["destination"]="https://workflow.example/webhook/fixture"
        self.assertEqual(len(self.load().handlers),1)
        row["transport"]="arbitrary"
        with self.assertRaises(DeploymentError):
            self.load()
