"""Native governance inventory and strict request contracts."""
import unittest
from pydantic import ValidationError

from platform_core.postgres_document_governance import DLPEnablement, LabelRestriction, _target, _classification, _revision
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import DocumentGovernanceRuntimeRole, RuntimeRoleError


class DocumentGovernanceTests(unittest.TestCase):
    def test_role(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        profile=DocumentGovernanceRuntimeRole(db,"governance")
        tables,seq=profile._profile(18)
        self.assertEqual({n for n,p in tables.items() if "INSERT" in p},
                         {"document_labels","project_dlp_policies","audit_events"})
        self.assertEqual({n for n,p in tables.items() if "UPDATE" in p},{"document_labels","project_dlp_policies"})
        self.assertFalse(any("DELETE" in p or "TRUNCATE" in p for p in tables.values()))
        self.assertEqual(tables["artifacts"],("SELECT",))
        self.assertEqual(tables["context_revisions"],())
        self.assertEqual(tables["connector_credentials"],())
        self.assertEqual(seq,("USAGE",))
        with self.assertRaises(RuntimeRoleError):
            profile._profile(17)

    def test_strict_inputs(self):
        self.assertEqual(_target("context","fixture"),("contexts","context_id"))
        with self.assertRaises(ValueError):
            _target("task","fixture")
        for bad in (True,-1,4,"2"):
            with self.assertRaises(ValueError):
                _classification(bad)
        for bad in (True,-1,2**63-1,"1"):
            with self.assertRaises(ValueError):
                _revision(bad)
        for model,body in ((LabelRestriction,{"classification":True,"expected_revision":0}),
            (LabelRestriction,{"classification":2,"expected_revision":"0"}),
            (DLPEnablement,{"personal_data":"true","expected_revision":0}),
            (DLPEnablement,{"personal_data":True,"expected_revision":0,"tenant_id":"other"})):
            with self.assertRaises(ValidationError):
                model(**body)
