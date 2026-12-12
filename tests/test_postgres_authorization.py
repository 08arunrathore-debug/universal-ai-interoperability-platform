"""SQL-shaped fixtures for PostgreSQL context authorization; no live provider claims."""
import json
import sqlite3
import unittest

from platform_core.content_policy import ContentRejected
from platform_core.context_store import AccessDenied, Principal
from platform_core.postgres_authorization import (
    authorize_context, authorize_project, authorize_publication,
)
from platform_core.postgres_persistence import PersistenceError


class QueryFixture:
    """SQLite executes the parameterized SQL against a minimal namespaced fixture.

    Only PostgreSQL transaction introspection and placeholders are substituted.
    This is not evidence of PostgreSQL transaction or isolation semantics.
    """
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.info = type("Info", (), {"transaction_status": 2})()
        self.isolation = "serializable"
        self.calls = []
        self.db.executescript("""
            ATTACH DATABASE ':memory:' AS uai_persistence;
            CREATE TABLE uai_persistence.projects(tenant_id,project_id);
            CREATE TABLE uai_persistence.memberships(tenant_id,project_id,user_id,role);
            CREATE TABLE uai_persistence.principal_suspensions(tenant_id,user_id);
            CREATE TABLE uai_persistence.principal_attributes(tenant_id,user_id,clearance,subject_type);
            CREATE TABLE uai_persistence.project_retention(tenant_id,project_id,archived_at);
            CREATE TABLE uai_persistence.project_access_policies(tenant_id,project_id,classification,permissions,subject_types);
            CREATE TABLE uai_persistence.document_labels(tenant_id,project_id,kind,resource_id,classification);
            CREATE TABLE uai_persistence.project_dlp_policies(tenant_id,project_id,personal_data);
            INSERT INTO uai_persistence.projects VALUES ('t','p'),('other','p'),('t','q');
            INSERT INTO uai_persistence.memberships VALUES
                ('t','p','alice','writer'),('t','p','bob','viewer'),('other','p','alice','viewer');
        """)

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if sql == "SHOW transaction_isolation":
            return self.db.execute("SELECT ?", (self.isolation,))
        return self.db.execute(sql.replace("%s", "?"), params)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.conn = QueryFixture()
        self.addCleanup(self.conn.db.close)
        self.alice = Principal("t", "alice")
        self.bob = Principal("t", "bob")

    def add_policy(self, rules, types=("human",), classification=1):
        self.conn.db.execute("DELETE FROM uai_persistence.project_access_policies")
        self.conn.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES (?,?,?,?,?)",
                             ("t", "p", classification, json.dumps(rules), json.dumps(types)))

    def add_subject(self, clearance=2, kind="human"):
        self.conn.db.execute("DELETE FROM uai_persistence.principal_attributes")
        self.conn.db.execute("INSERT INTO uai_persistence.principal_attributes VALUES (?,?,?,?)",
                             ("t", "alice", clearance, kind))

    def test_membership_write_and_tenant_boundaries(self):
        self.assertEqual(authorize_context(self.conn, self.alice, "p", "ctx"), "writer")
        self.assertEqual(authorize_context(self.conn, self.bob, "p", "ctx"), "viewer")
        self.assertEqual(authorize_publication(self.conn, self.alice, "p", "s", "body"), "writer")
        with self.assertRaises(AccessDenied):
            authorize_publication(self.conn, self.bob, "p", "s", "body")
        with self.assertRaises(AccessDenied):
            authorize_project(self.conn, self.bob, "p", operation="audit.read")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "q", "ctx")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, Principal("other", "bob"), "p", "ctx")
        self.assertEqual(authorize_context(self.conn, Principal("other", "alice"), "p", "ctx"), "viewer")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, {"tenant_id":"t","user_id":"alice"}, "p", "ctx")

    def test_suspension_archival_and_revocation_are_not_cached(self):
        self.assertEqual(authorize_context(self.conn, self.alice, "p", "ctx"), "writer")
        self.conn.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('other','alice')")
        self.assertEqual(authorize_context(self.conn, self.alice, "p", "ctx"), "writer")
        self.conn.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','alice')")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.conn.db.execute("DELETE FROM uai_persistence.principal_suspensions")
        self.conn.db.execute("INSERT INTO uai_persistence.project_retention VALUES ('t','p',123)")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.conn.db.execute("UPDATE uai_persistence.project_retention SET archived_at=NULL")
        self.conn.db.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND user_id='alice'")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")

    def test_exact_rules_override_wildcard_and_attributes_restrict(self):
        self.add_policy({"*":["writer"],"context.write":[]})
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.add_subject()
        self.assertEqual(authorize_context(self.conn, self.alice, "p", "ctx"), "writer")
        with self.assertRaises(AccessDenied):
            authorize_publication(self.conn, self.alice, "p", "s", "body")
        self.add_subject(clearance=0)
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.add_subject(kind="service")
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.add_subject()
        self.add_policy({"context.write":["writer"]})
        with self.assertRaises(AccessDenied):
            authorize_context(self.conn, self.alice, "p", "ctx")

    def test_invalid_persisted_policy_fails_closed(self):
        self.add_subject()
        self.add_policy({"*":["writer"]})
        for value in ('broken', '[]', '{"*":"writer"}', '{"*":["writer"],"*":[]}',
                      '{"*":["writer"],"other":[{}]}'):
            self.conn.db.execute("UPDATE uai_persistence.project_access_policies SET permissions=?", (value,))
            with self.assertRaises(AccessDenied):
                authorize_context(self.conn, self.alice, "p", "ctx")

    def test_context_labels_apply_to_read_and_append_only_in_scope(self):
        self.conn.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context','ctx',3)")
        self.conn.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('other','p','context','open',3)")
        self.assertEqual(authorize_context(self.conn, self.alice, "p", "open"), "writer")
        for clearance in (None, 2):
            if clearance is not None:
                self.add_subject(clearance)
            with self.assertRaises(AccessDenied):
                authorize_context(self.conn, self.alice, "p", "ctx")
            with self.assertRaises(AccessDenied):
                authorize_publication(self.conn, self.alice, "p", "s", "body", context_id="ctx")
        self.add_subject(3)
        self.assertEqual(authorize_context(self.conn, self.alice, "p", "ctx"), "writer")
        self.assertEqual(authorize_publication(self.conn, self.alice, "p", "s", "body", context_id="ctx"), "writer")

    def test_dlp_uses_current_project_policy_after_authorization(self):
        synthetic = "4111 1111 1111 1111"
        self.assertEqual(authorize_publication(self.conn, self.alice, "p", "s", synthetic), "writer")
        self.conn.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        with self.assertRaises(ContentRejected):
            authorize_publication(self.conn, self.alice, "p", "s", synthetic)
        with self.assertRaises(AccessDenied):
            authorize_publication(self.conn, self.bob, "p", "s", synthetic)
        with self.assertRaises(ContentRejected):
            authorize_publication(self.conn, self.alice, "p", "s", "-----BEGIN PRIVATE KEY-----")
        self.conn.db.execute("UPDATE uai_persistence.project_dlp_policies SET personal_data=2")
        with self.assertRaises(AccessDenied):
            authorize_publication(self.conn, self.alice, "p", "s", "body")

    def test_transaction_and_operation_guardrails(self):
        self.conn.info.transaction_status = 0
        with self.assertRaises(PersistenceError):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.conn.info.transaction_status = 2
        self.conn.isolation = "read committed"
        with self.assertRaises(PersistenceError):
            authorize_context(self.conn, self.alice, "p", "ctx")
        self.conn.isolation = "serializable"
        with self.assertRaises(ValueError):
            authorize_project(self.conn, self.alice, "p", operation="unknown")
        with self.assertRaises(ValueError):
            authorize_context(self.conn, self.alice, "p", "")
