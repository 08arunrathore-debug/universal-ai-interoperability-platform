"""Brokered actions using SQL-shaped fixture and HTTP mock transports."""
import asyncio
import unittest
from unittest.mock import patch
import httpx
from platform_core.context_store import Principal, AccessDenied, Conflict
from platform_core.credential_broker import CredentialMaterial
from platform_core.postgres_approved_actions import ExternalActionUnavailable
from platform_core.postgres_credential_broker import ConnectorCredentialAdmin, PostgresBrokeredActions, brokered_binding
import test_postgres_approved_actions as action_fixture
from test_postgres_approved_actions import inline


class Provider:
    def __init__(self):
        self.calls=0
        self.version=1
        self.callback=None
    def validate_reference(self,reference):
        if reference not in ("uaip/github","uaip/rotated"):
            raise ValueError("invalid reference")
    async def read(self,reference):
        self.calls+=1
        if self.callback:
            self.callback()
        return CredentialMaterial("fixture-connector-secret",self.version)


class BrokerTests(unittest.TestCase):
    def setUp(self):
        # Reuse the fixture setup only, not its test methods.
        action_fixture.ExternalActionTests.setUp(self)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.connector_credentials(tenant_id,project_id,binding_id,action_kind,connector,
                destination,provider_id,reference,material_version,revision,enabled,PRIMARY KEY(tenant_id,project_id,binding_id),
                UNIQUE(tenant_id,project_id,action_kind));
            CREATE TABLE uai_persistence.connector_credential_uses(tenant_id,project_id,action_id,claim_id,binding_id,
                binding_revision,material_version,authorized_at,expires_at,PRIMARY KEY(tenant_id,project_id,action_id));
        """)
        for p in (patch("platform_core.postgres_credential_broker._db_call",side_effect=inline),
                  patch("platform_core.postgres_credential_broker._time",side_effect=lambda conn:self.now),
                  patch("platform_core.postgres_credential_broker.SchemaMigrator._ledger",return_value=17)):
            p.start()
            self.addCleanup(p.stop)
        self.provider=Provider()
        self.providers={"vault":self.provider}
        self.admin=ConnectorCredentialAdmin(self.db,self.providers)
        self.descriptor=self.admin.provision("t","p","github","github.create","github","owner/repo",
            "vault","uaip/github",material_version=1)
        self.effects=[]
        self.callback=None
        def endpoint(request):
            self.effects.append((request.method,str(request.url)))
            self.assertEqual(request.headers["authorization"],"Bearer fixture-connector-secret")
            if self.callback:
                self.callback()
            return httpx.Response(201,json={"number":1})
        self.transport=httpx.MockTransport(endpoint)
        self.service=self.make_service(self.descriptor)
        self.action=self.service.submit(self.a,"p","github.create",{"operation":"create_issue","title":"Review","body":"Details"},"broker-one")
        self.aid=self.action["action_id"]
        self.approval=self.service.preview(self.r,"p",self.aid,"worker")["approval_binding"]

    def submit(self,message="test",key="one"):
        return self.actions.submit(self.a,"p","fixture",{"message":message},key)

    def make_service(self,descriptor):
        return PostgresBrokeredActions(self.db,{("t","p","github.create"):
            brokered_binding(descriptor,transport=self.transport)},self.providers)

    def approve(self):
        self.service.decide(self.r,"p",self.aid,"worker",approval_binding=self.approval,approved=True)

    def execute(self,worker=None):
        return asyncio.run(self.service.run(worker or self.w,"p",self.aid,approval_binding=self.approval))

    def rotate(self,enabled=True):
        return self.admin.rotate("t","p","github",reference="uaip/rotated" if enabled else "uaip/github",
            material_version=2 if enabled else 1,enabled=enabled,expected_revision=1)

    def test_approval_and_one_use_no_secret_persistence(self):
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertEqual(self.provider.calls,0)
        self.approve()
        self.assertEqual(self.execute()["result"]["number"],1)
        self.assertEqual(self.effects,[("POST","https://api.github.com/repos/owner/repo/issues")])
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(self.provider.calls,1)
        dump=" ".join(str(row) for table in ("connector_credentials","connector_credential_uses","external_action_outcomes")
            for row in self.f.db.execute("SELECT * FROM uai_persistence."+table))
        self.assertNotIn("fixture-connector-secret",dump)

    def test_disable_before_claim(self):
        self.approve()
        self.rotate(False)
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertEqual(self.provider.calls,0)

    def test_rotation_during_provider_read(self):
        self.approve()
        self.provider.callback=self.rotate
        with self.assertRaises(ExternalActionUnavailable):
            self.execute()
        self.assertEqual(self.effects,[])
        self.assertEqual(self.provider.calls,1)

    def test_wrong_provider_version(self):
        self.approve()
        self.provider.version=2
        with self.assertRaises(ExternalActionUnavailable):
            self.execute()
        self.assertEqual(self.effects,[])

    def test_rotation_during_effect_is_uncertain(self):
        self.approve()
        self.callback=self.rotate
        with self.assertRaises(ExternalActionUnavailable):
            self.execute()
        self.assertEqual(len(self.effects),1)
        self.now+=61
        self.assertEqual(self.service.recover_expired(self.r,"p",self.aid,consent=True),"unknown")
        self.assertEqual(self.service.get(self.r,"p",self.aid)["status"],"unknown")

    def test_worker_and_cas(self):
        self.approve()
        with self.assertRaises(AccessDenied):
            self.execute(self.w2)
        self.rotate()
        with self.assertRaises(Conflict):
            self.rotate()
        self.assertEqual(self.provider.calls,0)
