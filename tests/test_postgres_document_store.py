"""SQL-shaped artifact/handoff tests. No live PostgreSQL acceptance claim."""
import unittest

from platform_core.context_store import Principal, AccessDenied, NotFound, IntegrityError
from platform_core.content_policy import ContentRejected
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_document_store import PostgresArtifactStore, PostgresHandoffStore
from test_postgres_context_store import Fixture


class DocumentTests(unittest.TestCase):
    def setUp(self):
        self.f=Fixture()
        self.addCleanup(self.f.db.close)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.artifacts(tenant_id,project_id,artifact_id,author,title,content,
                content_hash,created_at,PRIMARY KEY(tenant_id,project_id,artifact_id));
            CREATE TABLE uai_persistence.handoffs(tenant_id,project_id,handoff_id,author,summary,instructions,
                created_at,binding_hash,PRIMARY KEY(tenant_id,project_id,handoff_id));
            CREATE TABLE uai_persistence.handoff_context_refs(tenant_id,project_id,handoff_id,position,context_id,version,
                PRIMARY KEY(tenant_id,project_id,handoff_id,position));
        """)
        db=PostgresDatabase(PostgresTarget("db","runtime"),lambda:None)
        db.transaction=self.f.transaction
        self.context=PostgresContextStore(db)
        self.art=PostgresArtifactStore(db)
        self.handoff=PostgresHandoffStore(db)
        self.a=Principal("t","alice")
        self.b=Principal("t","bob")
        self.other=Principal("other","alice")

    def artifact(self,title="Report"):
        return self.art.publish(self.a,"p",title,b"test body")

    def refs(self):
        ctx=self.context.publish(self.a,"p","Context","source body")
        return [dict(context_id=ctx["context_id"],version=1)]

    def hand(self,refs=None):
        return self.handoff.create(self.a,"p","Summary","Instructions",refs if refs is not None else self.refs())

    def test_artifact_roundtrip_integrity_scope_and_write_policy(self):
        item=self.artifact()
        ident=item["artifact_id"]
        self.assertEqual(self.art.get(self.b,"p",ident),item)
        with self.assertRaises(NotFound):
            self.art.get(self.other,"p",ident)
        with self.assertRaises(NotFound):
            self.art.get(self.a,"q",ident)
        with self.assertRaises(AccessDenied):
            self.art.publish(self.b,"p","Bad",b"body")
        self.f.db.execute("UPDATE uai_persistence.artifacts SET content=?",(b"tampered",))
        with self.assertRaises(IntegrityError):
            self.art.get(self.b,"p",ident)
        self.assertEqual(self.art.list(self.b,"p")["items"],[])

    def test_artifact_visible_pagination_and_current_label(self):
        rows=[self.artifact(str(i)) for i in range(4)]
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','artifact',?,3)",
            (rows[-1]["artifact_id"],))
        page=self.art.list(self.b,"p",limit=1)
        self.assertEqual(page["items"][0]["artifact_id"],rows[-2]["artifact_id"])
        self.assertNotIn("content",page["items"][0])
        rest=self.art.list(self.b,"p",cursor=page["next_cursor"])
        self.assertEqual(len(rest["items"]),2)
        with self.assertRaises(ValueError):
            self.art.list(self.b,"p",cursor=rows[-1]["artifact_id"])

    def test_handoff_pinned_references_and_inherited_label(self):
        refs=self.refs()
        h=self.hand(refs)
        self.context.publish(self.a,"p","Later","new body",context_id=refs[0]["context_id"],expected_version=1)
        self.assertEqual(self.handoff.get(self.b,"p",h["handoff_id"]),h)
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',?,2)",(refs[0]["context_id"],))
        with self.assertRaises(AccessDenied):
            self.handoff.get(self.b,"p",h["handoff_id"])
        self.assertEqual(self.handoff.list(self.b,"p")["items"],[])
        self.f.db.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','bob',2,'human')")
        self.assertEqual(self.handoff.get(self.b,"p",h["handoff_id"]),h)
        self.f.db.execute("UPDATE uai_persistence.handoffs SET instructions='changed'")
        with self.assertRaises(IntegrityError):
            self.handoff.get(self.b,"p",h["handoff_id"])

    def test_handoff_reference_validation_and_context_read_policy(self):
        refs=self.refs()
        with self.assertRaises(ValueError):
            self.hand(refs+refs)
        with self.assertRaises(ValueError):
            self.hand([dict(context_id=refs[0]["context_id"],version=True)])
        with self.assertRaises(NotFound):
            self.hand([dict(context_id=refs[0]["context_id"],version=2)])
        self.f.db.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','alice',3,'human')")
        self.f.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t','p',0,?,?)",
            ('{"*":["writer"],"context.read":[]}','["human"]'))
        with self.assertRaises(AccessDenied):
            self.hand(refs)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.handoffs").fetchone()[0],0)

    def test_dlp_current_policy_and_atomic_audit(self):
        item=self.art.publish(self.a,"p","Card",b"4111 1111 1111 1111")
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        with self.assertRaises(ContentRejected):
            self.art.get(self.b,"p",item["artifact_id"])
        with self.assertRaises(ContentRejected):
            self.art.publish(self.a,"p","Card",b"4111 1111 1111 1111")
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.artifact()
        with self.assertRaises(PersistenceError):
            self.hand([])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.artifacts").fetchone()[0],1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.handoffs").fetchone()[0],0)

    def test_handoff_metadata_and_current_revocation(self):
        h=self.hand([])
        row=self.handoff.list(self.b,"p")["items"][0]
        self.assertEqual(row["handoff_id"],h["handoff_id"])
        for name in ("instructions","context_refs","binding_hash"):
            self.assertNotIn(name,row)
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','bob')")
        with self.assertRaises(AccessDenied):
            self.handoff.get(self.b,"p",h["handoff_id"])
        with self.assertRaises(AccessDenied):
            self.art.list(self.b,"p")

    def test_input_and_commit_failure(self):
        for body in (b"",b"x"*1048577,"not bytes"):
            with self.assertRaises(ValueError):
                self.art.publish(self.a,"p","Bad",body)
        for limit in (0,101,True):
            with self.assertRaises(ValueError):
                self.art.list(self.a,"p",limit=limit)
        self.f.commit_failure="08006"
        with self.assertRaises(PersistenceError):
            self.artifact()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.artifacts").fetchone()[0],0)
