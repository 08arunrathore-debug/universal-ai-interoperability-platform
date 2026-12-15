"""Owner paths must reject historical scopes before accessing payloads."""
from contextlib import contextmanager
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_knowledge_organization import OrganizationKnowledgeAdmin
from platform_core.postgres_credential_broker import ConnectorCredentialAdmin
from platform_core.postgres_persistence import PersistenceError


class RecoveredOwnerTests(unittest.TestCase):
    def test_historical_collection_preview_export_grant_and_revoke(self):
        # Use the owner method's real scope check with a minimal historical
        # collection. Activation inventory is exercised by the real TLS fixture.
        admin=object.__new__(OrganizationKnowledgeAdmin)
        admin._recovery_activation="a"*64
        conn=Mock()
        conn.execute.return_value.fetchone.return_value=(1,)

        @contextmanager
        def transaction(tenant,*,read_only=False):
            yield conn

        admin._transaction=transaction
        with patch("platform_core.postgres_knowledge_organization._collection",
                   return_value={"project_id":"historical"}), \
                patch("platform_core.postgres_knowledge_organization._source") as source:
            for operation in (
                    lambda:admin.preview("t","collection","item",1),
                    lambda:admin.export("t","collection","item",1,binding="fixture",consent=True),
                    lambda:admin.set_grant("t","collection","fresh","person",False,expected_revision=0),
                    lambda:admin.revoke("t","collection",expected_revision=1)):
                with self.assertRaisesRegex(PersistenceError,"historical project"):
                    operation()
            source.assert_not_called()
        self.assertEqual(conn.execute.call_count,4)

    def test_credential_disable_still_checks_historical_scope(self):
        admin=object.__new__(ConnectorCredentialAdmin)
        admin._schema_version=19
        admin._recovery_activation="a"*64
        conn=Mock()

        @contextmanager
        def transaction(*,read_only):
            yield conn

        admin._tx=transaction
        with patch("platform_core.postgres_v19_fresh_scope.verify_v19_owner_scope",
                   side_effect=PersistenceError("historical project permanently fenced")) as gate, \
                patch("platform_core.postgres_credential_broker._load") as load:
            with self.assertRaisesRegex(PersistenceError,"historical project"):
                admin.rotate("t","historical","binding",reference="fixture/path",
                    material_version=1,enabled=False,expected_revision=1)
            gate.assert_called_once_with(conn,"t","historical","a"*64)
            load.assert_not_called()
