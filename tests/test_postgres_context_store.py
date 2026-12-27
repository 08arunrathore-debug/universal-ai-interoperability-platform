"""SQL-shaped fixture coverage for native context store; no live PG claims."""
from contextlib import contextmanager
import sqlite3
from types import SimpleNamespace
import unittest

from platform_core.content_policy import ContentRejected
from platform_core.context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_persistence import PersistenceError, PostgresDatabase, PostgresTarget


class SimulatedDriverError(Exception):
    def __init__(self, state):
        self.sqlstate = state
        super().__init__("sensitive driver details")


class Fixture:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.info = type("Info", (), {"transaction_status": 2})()
        self.calls = []
        self.flags = []
        self.fail = None
        self.commit_failure = None
        self.poll_lock_result = (True,)
        self.poll_lock_results = {}
        self.db.executescript("""
            ATTACH DATABASE ':memory:' AS uai_persistence;
            CREATE TABLE uai_persistence.projects(tenant_id,project_id,PRIMARY KEY(tenant_id,project_id));
            CREATE TABLE uai_persistence.memberships(tenant_id,project_id,user_id,role);
            CREATE TABLE uai_persistence.principal_suspensions(tenant_id,user_id);
            CREATE TABLE uai_persistence.principal_attributes(tenant_id,user_id,clearance,subject_type);
            CREATE TABLE uai_persistence.project_retention(tenant_id,project_id,archived_at);
            CREATE TABLE uai_persistence.project_access_policies(tenant_id,project_id,classification,permissions,subject_types);
            CREATE TABLE uai_persistence.document_labels(tenant_id,project_id,kind,resource_id,classification);
            CREATE TABLE uai_persistence.project_dlp_policies(tenant_id,project_id,personal_data);
            CREATE TABLE uai_persistence.contexts(tenant_id,project_id,context_id,PRIMARY KEY(tenant_id,project_id,context_id));
            CREATE TABLE uai_persistence.context_revisions(tenant_id,project_id,context_id,version,author,summary,content,content_hash,created_at,
                PRIMARY KEY(tenant_id,project_id,context_id,version));
            CREATE TABLE uai_persistence.audit_events(seq INTEGER PRIMARY KEY,event_id,tenant_id,project_id,actor_id,operation,
                resource_id,resource_version,outcome,created_at);
            INSERT INTO uai_persistence.projects VALUES ('t','p'),('t','q'),('other','p');
            INSERT INTO uai_persistence.memberships VALUES
                ('t','p','alice','writer'),('t','p','bob','viewer'),('t','q','alice','writer'),
                ('other','p','alice','writer');
        """)

    @contextmanager
    def transaction(self, *, read_only=False):
        self.flags.append(read_only)
        self.db.commit()
        self.db.execute("BEGIN")
        try:
            yield self
            if self.commit_failure:
                raise SimulatedDriverError(self.commit_failure)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def execute(self, sql, args=()):
        self.calls.append((sql, tuple(args)))
        if self.fail and self.fail[0] in sql:
            raise SimulatedDriverError(self.fail[1])
        if sql == "SHOW transaction_isolation":
            return self.db.execute("SELECT 'serializable'")
        if sql == "SELECT pg_catalog.pg_try_advisory_xact_lock(%s::bigint)":
            return SimpleNamespace(fetchone=lambda: self.poll_lock_results.get(args[0],self.poll_lock_result))
        # Only syntax/placeholders differ; SQLite is not a PG isolation test.
        sql = (sql.replace("%s", "?").replace("pg_catalog.strpos", "instr")
               .replace("pg_catalog.lower", "lower").replace(' COLLATE "C"', ""))
        return self.db.execute(sql, args)


class ContextStoreTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.db.close)
        database = PostgresDatabase(PostgresTarget("db", "runtime"), lambda: None)
        database.transaction = self.fixture.transaction
        self.store = PostgresContextStore(database)
        self.alice = Principal("t", "alice")
        self.bob = Principal("t", "bob")
        self.other = Principal("other", "alice")

    def publish(self, summary="decision", content="original", **kwargs):
        return self.store.publish(self.alice, "p", summary, content, **kwargs)

    def test_create_append_pinned_reads_and_audit(self):
        first = self.publish()
        cid = first["context_id"]
        second = self.publish("updated", "next", context_id=cid, expected_version=1)
        self.assertEqual(second["previous_version"], 1)
        self.assertEqual(second["author"], "alice")
        self.assertEqual(self.store.get(self.bob, "p", cid), second)
        self.assertEqual(self.store.get(self.bob, "p", cid, version=1), first)
        with self.assertRaises(Conflict):
            self.publish(context_id=cid, expected_version=1)
        rows = self.fixture.db.execute("SELECT operation,resource_id,resource_version,outcome FROM uai_persistence.audit_events ORDER BY seq").fetchall()
        self.assertEqual(rows, [("context.publish",cid,1,"success"),("context.publish",cid,2,"success")])
        self.assertEqual(self.fixture.flags, [False,False,True,True,False])

    def test_current_authorization_and_tenant_isolation(self):
        cid = self.publish()["context_id"]
        for actor, project in ((self.other,"p"), (self.alice,"q")):
            with self.assertRaises(NotFound):
                self.store.get(actor, project, cid)
            self.assertEqual(self.store.list_latest(actor, project), [])
        with self.assertRaises(AccessDenied):
            self.store.publish(self.bob, "p", "s", "body", context_id=cid, expected_version=1)
        self.fixture.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','bob')")
        with self.assertRaises(AccessDenied):
            self.store.get(self.bob, "p", cid)
        self.fixture.db.execute("INSERT INTO uai_persistence.project_retention VALUES ('t','p',123)")
        with self.assertRaises(AccessDenied):
            self.store.search(self.alice, "p", "decision")

    def test_document_filter_before_page_and_search(self):
        ids = sorted(self.publish("Case % literal", "needle")["context_id"] for _ in range(4))
        self.fixture.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',?,3)", (ids[0],))
        self.fixture.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',?,3)", (ids[2],))
        page = self.store.list_latest_page(self.bob, "p", limit=1)
        self.assertEqual([x["context_id"] for x in page["items"]], [ids[1]])
        self.assertEqual(page["next_cursor"], ids[1])
        rest = self.store.search_page(self.bob, "p", "NEEDLE", limit=1, after=page["next_cursor"])
        self.assertEqual([x["context_id"] for x in rest["items"]], [ids[3]])
        self.assertIsNone(rest["next_cursor"])
        self.assertNotIn("content", rest["items"][0])
        self.assertEqual(len(self.store.search(self.bob, "p", "%")), 2)
        self.assertEqual(self.store.search(self.bob, "p", "_"), [])
        with self.assertRaises(AccessDenied):
            self.store.get(self.bob, "p", ids[0])
        self.fixture.db.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','bob',3,'human')")
        self.assertEqual(len(self.store.search(self.bob, "p", "needle")), 4)

    def test_only_latest_revision_is_searchable(self):
        first = self.publish("oldword", "obsolete")
        self.publish("newword", "current", context_id=first["context_id"], expected_version=1)
        self.assertEqual(self.store.search(self.alice, "p", "oldword"), [])
        result = self.store.search(self.alice, "p", "NEWWORD")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["version"], 2)
        self.assertNotIn("content", result[0])

    def test_corruption_and_missing_revisions(self):
        cid = self.publish()["context_id"]
        with self.assertRaises(NotFound):
            self.store.get(self.alice, "p", cid, version=2)
        self.fixture.db.execute("UPDATE uai_persistence.context_revisions SET content='tampered'")
        with self.assertRaises(IntegrityError):
            self.store.get(self.alice, "p", cid)

    def test_dlp_and_transactional_audit_rollback(self):
        self.fixture.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        with self.assertRaises(ContentRejected):
            self.publish(content="4111 1111 1111 1111")
        self.fixture.fail = ("INSERT INTO uai_persistence.audit_events", "XX000")
        with self.assertRaises(PersistenceError) as caught:
            self.publish()
        self.assertNotIn("sensitive", str(caught.exception))
        for table in ("contexts","context_revisions","audit_events"):
            self.assertEqual(self.fixture.db.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()[0], 0)

    def test_conflict_and_ambiguous_commit_not_replayed(self):
        self.fixture.fail = ("INSERT INTO uai_persistence.context_revisions", "23505")
        with self.assertRaises(Conflict):
            self.publish()
        self.fixture.fail = None
        self.fixture.commit_failure = "40001"
        with self.assertRaises(Conflict):
            self.publish()
        self.fixture.commit_failure = "08006"
        with self.assertRaises(PersistenceError):
            self.publish()
        self.assertEqual(self.fixture.flags, [False,False,False])
        self.assertEqual(self.fixture.db.execute("SELECT count(*) FROM uai_persistence.contexts").fetchone()[0], 0)

    def test_input_validation_and_no_sql_injection(self):
        for version in (True,-1,2**63-1):
            with self.assertRaises(ValueError):
                self.publish(expected_version=version)
        with self.assertRaises(ValueError):
            self.publish(content="bad\x00text")
        with self.assertRaises(ValueError):
            self.store.list_latest_page(self.alice, "p", limit=True)
        with self.assertRaises(ValueError):
            self.store.search(self.alice, "p", "")
        self.publish(content="' OR 1=1 --")
        self.assertEqual(len(self.store.search(self.alice, "p", "' OR 1=1 --")), 1)
        self.assertEqual(self.store.search(self.alice, "p", "' OR 2=2 --"), [])
