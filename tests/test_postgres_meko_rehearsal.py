"""Disposable real PostgreSQL v18 candidate rehearsal (no Meko traffic).

Only the dedicated TLS CI database may be provisioned. The owner seeds synthetic
native knowledge; candidate operations use a different, append-only login.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
import secrets
from threading import Barrier
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_sync import ExportScope
from platform_core.postgres_knowledge_promotion import PromotionAdmin, PostgresKnowledgePromotion
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_meko import PostgresMekoAuthority
from platform_core.postgres_meko_review import PostgresMekoExportReviews, REVIEW_SCHEMA
from platform_core.postgres_persistence import PersistenceError, PostgresDatabase, PostgresTarget, SchemaMigrator

DB = "uai_ci_meko_review"
OWNER = "uai_ci_owner"
ROLE = "uai_ci_meko_review_runtime"
# Explicit minimum inventory for this authored-promotion rehearsal. Derived
# knowledge and future dispatcher profiles require separate privilege review.
READ = ("projects", "memberships", "principal_attributes", "principal_suspensions",
        "project_retention", "project_access_policies", "project_dlp_policies",
        "applications", "knowledge_namespaces", "knowledge_grants",
        "knowledge_approvers", "knowledge_items", "knowledge_revisions",
        "knowledge_promotions", "knowledge_promotion_events", "knowledge_retention",
        "knowledge_sources", "knowledge_derived_sources")
CANDIDATE = ("meko_export_reviews", "meko_export_revocations")


@unittest.skipUnless(os.environ.get("UAI_TEST_POSTGRES_MEKO_REHEARSAL") == "1",
                     "optional dedicated real PostgreSQL Meko candidate rehearsal")
class RealMekoReviewTests(unittest.TestCase):
    def test_candidate_schema_role_and_review_lifecycle(self):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        dsn = os.environ["UAI_TEST_POSTGRES_DSN"]
        config = conninfo_to_dict(dsn)
        # Refuse any non-disposable target before connecting/mutating.
        self.assertEqual((config.get("host"), config.get("dbname"), config.get("user"),
                          config.get("sslmode")), ("127.0.0.1", DB, OWNER, "verify-full"))
        self.assertTrue(config.get("sslrootcert"))
        self.assertNotIn("hostaddr", config)
        self.assertNotIn("service", config)
        owner = PostgresDatabase(PostgresTarget(DB, OWNER),
                                 lambda: psycopg.connect(dsn, autocommit=True))
        migrator = SchemaMigrator(owner)
        self.assertEqual(migrator.status()["version"], 0)
        self.assertEqual(migrator.migrate(expected_version=0, execute=True)["version"], 18)
        with owner.transaction() as conn:
            for table in CANDIDATE:
                self.assertEqual(conn.execute("SELECT to_regclass(%s)",
                                              ("uai_persistence." + table,)).fetchone(), (None,))
            for statement in REVIEW_SCHEMA:
                conn.execute(statement)
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('t','p')")
            conn.execute("""INSERT INTO uai_persistence.memberships VALUES
                ('t','p','worker','writer'),('t','p','human','writer')""")
            conn.execute("""INSERT INTO uai_persistence.principal_attributes VALUES
                ('t','worker',2,'service'),('t','human',2,'human')""")
            conn.execute("""INSERT INTO uai_persistence.applications VALUES
                ('t','p','app','Fixture','codex','stdio','enabled','human','now')""")
            password = secrets.token_hex(24)
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                                 "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}").format(
                                     sql.Identifier(ROLE), sql.Literal(password)))
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA uai_persistence TO {}").format(sql.Identifier(ROLE)))
            for table in (*READ, *CANDIDATE, "knowledge_audit"):
                privileges = ("SELECT, INSERT" if table in CANDIDATE else
                              "INSERT" if table == "knowledge_audit" else "SELECT")
                conn.execute(sql.SQL("GRANT " + privileges + " ON {} TO {}").format(
                    sql.Identifier("uai_persistence", table), sql.Identifier(ROLE)))
        self.assertEqual(migrator.status()["version"], 18)

        admin = PromotionAdmin(owner)
        private = admin.provision("t", "p", classification="public", application_id="app",
                                  service_principal="worker")
        shared = admin.provision("t", "p", classification="public")
        for actor in ("worker", "human"):
            admin.set_grant("t", "p", shared, actor, "writer", expected_revision=0)
        admin.set_approver("t", "p", shared, "human", True, expected_revision=0)
        worker, human = Principal("t", "worker"), Principal("t", "human")
        source = PostgresKnowledgeStore(owner).publish(worker, "p", private, "Fixture",
                                                       "Use synthetic test fixtures", "source")
        promotion = PostgresKnowledgePromotion(owner)
        pending = promotion.request_promotion(worker, "p", private, source["knowledge_id"],
                                              1, shared, "promotion")
        ident = promotion.decide_promotion(human, "p", shared, pending["promotion_id"], True,
            expected_revision=1, binding_hash=pending["binding_hash"])["promotion_id"]

        runtime_dsn = make_conninfo(dsn, user=ROLE, password=password)
        def compose(scope):
            runtime = PostgresDatabase(PostgresTarget(DB, ROLE),
                                       lambda: psycopg.connect(runtime_dsn, autocommit=True))
            return runtime, PostgresMekoExportReviews(PostgresMekoAuthority(runtime, scope))

        scope = ExportScope("t", "p", shared, "pack", "http://127.0.0.1:7777/mcp", "worker",
                            enabled=True, isolated_datapack_approved=True)
        runtime, review = compose(scope)
        with runtime.transaction(read_only=True) as conn:
            self.assertEqual(conn.execute("SELECT current_user").fetchone(), (ROLE,))
            self.assertEqual(conn.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone(),
                             (True,))
            self.assertFalse(conn.execute("SELECT has_schema_privilege(current_user,'uai_persistence','CREATE')").fetchone()[0])
            rows = conn.execute("""SELECT c.relname, has_table_privilege(current_user,c.oid,'SELECT'),
                has_table_privilege(current_user,c.oid,'INSERT'),
                has_table_privilege(current_user,c.oid,'UPDATE'),
                has_table_privilege(current_user,c.oid,'DELETE'),
                has_table_privilege(current_user,c.oid,'TRUNCATE'),
                has_table_privilege(current_user,c.oid,'REFERENCES'),
                has_table_privilege(current_user,c.oid,'TRIGGER')
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p')""").fetchall()
            self.assertTrue(set((*READ, *CANDIDATE, "knowledge_audit")) <= {r[0] for r in rows})
            for name, select, insert, *forbidden in rows:
                self.assertEqual((select, insert), (name in (*READ, *CANDIDATE),
                                                     name in (*CANDIDATE, "knowledge_audit")), name)
                self.assertFalse(any(forbidden), name)
        for statement in (
            "UPDATE uai_persistence.meko_export_reviews SET reviewer='other' WHERE false",
            "DELETE FROM uai_persistence.meko_export_revocations WHERE false",
            "TRUNCATE uai_persistence.meko_export_reviews",
            "CREATE TABLE uai_persistence.forbidden (id int)",
            "UPDATE uai_persistence.knowledge_grants SET revision=99 WHERE false",
            "SELECT * FROM uai_persistence.schema_migrations",
        ):
            with self.subTest(statement=statement), self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with runtime.transaction() as conn:
                    conn.execute(statement)

        preview = review.authority.preview_export(human, ident)
        def issue(service, key, principal=human):
            return service.review_export(principal, ident, expected_payload_hash=preview["payload_hash"],
                                         request_key=key, consent=True)

        with self.assertRaises(AccessDenied):
            issue(review, "no-service-consent", worker)
        with self.assertRaises(AccessDenied):
            issue(review, "wrong-tenant", Principal("other", "human"))
        def counts():
            with owner.transaction(read_only=True) as conn:
                return tuple(conn.execute("SELECT count(*) FROM uai_persistence." + table).fetchone()[0]
                             for table in CANDIDATE) + (conn.execute(
                    "SELECT count(*) FROM uai_persistence.knowledge_audit WHERE operation LIKE 'meko.review.%'"
                ).fetchone()[0],)

        # Force actual audit INSERT denial, not a simulated database exception.
        def audit_grant(allow):
            with owner.transaction() as conn:
                conn.execute(sql.SQL(("GRANT INSERT ON uai_persistence.knowledge_audit TO " if allow else
                                      "REVOKE INSERT ON uai_persistence.knowledge_audit FROM ") + "{}"
                                     ).format(sql.Identifier(ROLE)))

        audit_grant(False)
        try:
            with self.assertRaises(PersistenceError):
                issue(review, "audit-failure")
        finally:
            audit_grant(True)
        self.assertEqual(counts(), (0, 0, 0))

        # Concurrent same-key transactions either share the ID or return a
        # conflict requiring inspection; no automatic retries of unknown writes.
        barrier = Barrier(2, timeout=10)
        def concurrent_issue():
            _, service = compose(scope)
            barrier.wait()
            try:
                return issue(service, "shared-key")
            except Conflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: concurrent_issue(), range(2)))
        review_id = issue(review, "shared-key")
        self.assertIn(review_id, results)
        self.assertTrue(all(r in (None, review_id) for r in results))
        self.assertEqual(counts(), (1, 0, 1))
        _, restarted = compose(scope)
        row = {**preview, "review_id": review_id, "reviewer": human.user_id}
        self.assertEqual(issue(restarted, "shared-key"), review_id)
        self.assertTrue(restarted.authorize_export(scope, row))
        self.assertFalse(restarted.authorize_export(scope, {**row, "payload_hash": "sha256:"+"0"*64}))
        foreign_scope = replace(scope, datapack="other")
        _, foreign = compose(foreign_scope)
        self.assertFalse(foreign.authorize_export(foreign_scope, row))
        with self.assertRaises(Conflict):
            foreign.revoke(human, review_id, expected_revision=1)

        # Exercise the actual candidate PK/unique, digest/revision and FK DDL
        # directly on the disposable database; each failing write rolls back.
        with owner.transaction(read_only=True) as conn:
            persisted = list(conn.execute("SELECT * FROM uai_persistence.meko_export_reviews").fetchone())
        self.assertNotIn("shared-key", repr(persisted))
        self.assertNotIn("Use synthetic test fixtures", repr(persisted))
        for index, value, error in (
            (4, review_id, psycopg.errors.UniqueViolation),
            (4, "second-id", psycopg.errors.UniqueViolation),
            (3, "bad-digest", psycopg.errors.CheckViolation),
            (12, 0, psycopg.errors.CheckViolation),
            (2, "missing-namespace", psycopg.errors.ForeignKeyViolation),
        ):
            changed = persisted.copy()
            changed[index] = value
            with self.subTest(column=index, value=value), self.assertRaises(error):
                with runtime.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.meko_export_reviews VALUES (" +
                                 ",".join(["%s"]*len(changed)) + ")", changed)
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            with runtime.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.meko_export_revocations VALUES (%s,%s,%s,%s,%s,%s)",
                             ("t", "p", shared, scope.binding, "missing-review", "human"))

        audit_grant(False)
        try:
            with self.assertRaises(PersistenceError):
                restarted.revoke(human, review_id, expected_revision=1)
        finally:
            audit_grant(True)
        self.assertEqual(counts(), (1, 0, 1))
        self.assertTrue(restarted.authorize_export(scope, row))
        restarted.revoke(human, review_id, expected_revision=1)
        self.assertFalse(restarted.authorize_export(scope, row))
        with self.assertRaises(Conflict):
            issue(restarted, "shared-key")
        fresh = {**row, "review_id": issue(restarted, "fresh-key")}
        self.assertTrue(restarted.authorize_export(scope, fresh))
        admin.set_grant("t", "p", shared, "worker", None, expected_revision=1)
        admin.set_grant("t", "p", shared, "worker", "writer", expected_revision=2)
        self.assertFalse(restarted.authorize_export(scope, fresh))
        with self.assertRaises(Conflict):
            issue(restarted, "fresh-key")
        self.assertEqual(counts(), (2, 1, 3))
        self.assertEqual(migrator.status()["version"], 18)
        with owner.transaction(read_only=True) as conn:
            events = conn.execute("""SELECT actor_id,operation,resource_id,resource_version
                FROM uai_persistence.knowledge_audit WHERE operation LIKE 'meko.review.%'""").fetchall()
        self.assertCountEqual(events, [("human", "meko.review.export", review_id, 1),
                                      ("human", "meko.review.revoked", review_id, 2),
                                      ("human", "meko.review.export", fresh["review_id"], 1)])

        # Separate journal role: reads review evidence but cannot issue or
        # revoke reviews. Fixed candidate DDL remains outside v18.
        from platform_core.meko_provider import MekoConfig, MekoDocument
        from platform_core.meko_sync import IndexedReceipt
        from platform_core.postgres_meko_journal import JOURNAL_SCHEMA, PostgresMekoJournal
        from platform_core.postgres_meko_dispatch import DISPATCH_SCHEMA, PostgresMekoDispatchGate

        journal_tables = ("meko_sync_scopes", "meko_sync_operations",
                          "meko_sync_events", "meko_sync_receipts", "meko_sync_collisions",
                          "meko_dispatch_intents", "meko_wire_checkpoints")
        journal_role = "uai_ci_meko_journal_runtime"
        journal_password = secrets.token_hex(24)
        with owner.transaction() as conn:
            for table in journal_tables:
                self.assertEqual(conn.execute("SELECT to_regclass(%s)",
                                              ("uai_persistence."+table,)).fetchone(), (None,))
            for statement in (*JOURNAL_SCHEMA, *DISPATCH_SCHEMA):
                conn.execute(statement)
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                                 "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}").format(
                                     sql.Identifier(journal_role), sql.Literal(journal_password)))
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA uai_persistence TO {}").format(sql.Identifier(journal_role)))
            for table in (*READ, *CANDIDATE, *journal_tables, "knowledge_audit"):
                privileges = ("SELECT, INSERT" if table in journal_tables else
                              "INSERT" if table == "knowledge_audit" else "SELECT")
                conn.execute(sql.SQL("GRANT "+privileges+" ON {} TO {}").format(
                    sql.Identifier("uai_persistence", table), sql.Identifier(journal_role)))
        journal_dsn = make_conninfo(dsn, user=journal_role, password=journal_password)
        claim_scope = replace(scope, dispatch_enabled=True)

        def compose_journal():
            db = PostgresDatabase(PostgresTarget(DB, journal_role),
                                  lambda: psycopg.connect(journal_dsn, autocommit=True))
            return db, PostgresMekoJournal(PostgresMekoExportReviews(PostgresMekoAuthority(db, claim_scope)))

        journal_db, journal = compose_journal()
        with journal_db.transaction(read_only=True) as conn:
            rows = conn.execute("""SELECT c.relname, has_table_privilege(current_user,c.oid,'SELECT'),
                has_table_privilege(current_user,c.oid,'INSERT'),
                has_table_privilege(current_user,c.oid,'UPDATE'),
                has_table_privilege(current_user,c.oid,'DELETE'),
                has_table_privilege(current_user,c.oid,'TRUNCATE'),
                has_table_privilege(current_user,c.oid,'REFERENCES'),
                has_table_privilege(current_user,c.oid,'TRIGGER')
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p')""").fetchall()
            self.assertTrue(set(journal_tables) <= {r[0] for r in rows})
            for name, select, insert, *forbidden in rows:
                self.assertEqual((select, insert), (name in (*READ, *CANDIDATE, *journal_tables),
                                                     name in (*journal_tables, "knowledge_audit")), name)
                self.assertFalse(any(forbidden), name)
            self.assertFalse(conn.execute("SELECT has_schema_privilege(current_user,'uai_persistence','CREATE')").fetchone()[0])
        for statement in (
            "INSERT INTO uai_persistence.meko_export_revocations SELECT * FROM uai_persistence.meko_export_revocations WHERE false",
            "UPDATE uai_persistence.meko_sync_events SET state='active' WHERE false",
            "DELETE FROM uai_persistence.meko_sync_receipts WHERE false",
            "UPDATE uai_persistence.meko_dispatch_intents SET kind='delete' WHERE false",
            "DELETE FROM uai_persistence.meko_dispatch_intents WHERE false",
            "UPDATE uai_persistence.meko_wire_checkpoints SET phase=1 WHERE false",
            "DELETE FROM uai_persistence.meko_wire_checkpoints WHERE false",
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with journal_db.transaction() as conn:
                    conn.execute(statement)

        first_id = issue(restarted, "journal-first")
        first = journal.stage(worker, first_id)
        second_source = PostgresKnowledgeStore(owner).publish(worker, "p", private, "Fixture two",
                                                               "Second synthetic rule", "source-two")
        second_pending = promotion.request_promotion(worker, "p", private, second_source["knowledge_id"],
                                                      1, shared, "promotion-two")
        second_ident = promotion.decide_promotion(human, "p", shared, second_pending["promotion_id"], True,
            expected_revision=1, binding_hash=second_pending["binding_hash"])["promotion_id"]
        second_preview = restarted.authority.preview_export(human, second_ident)
        second_review = restarted.review_export(human, second_ident, expected_payload_hash=second_preview["payload_hash"],
                                                request_key="journal-second", consent=True)
        second = journal.stage(worker, second_review)

        # Two different operations contend for the same datapack. Serializable
        # predicate reads must prevent both claims from committing.
        barrier = Barrier(2, timeout=10)
        def claim_one(row):
            _, service = compose_journal()
            barrier.wait()
            try:
                return row, service.claim(worker, row["operation"])
            except Conflict:
                return row, None
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(claim_one, (first, second)))
        self.assertEqual(sum(token is not None for _, token in claims), 1)
        winner, token = next((r, t) for r, t in claims if t is not None)
        loser = next(r for r, t in claims if t is None)
        _, journal = compose_journal()
        self.assertEqual(journal.status(worker, winner["operation"])["state"], "exporting")
        self.assertEqual(journal.status(worker, loser["operation"])["state"], "queued")
        receipt = IndexedReceipt(winner["operation"], scope.datapack, "ci-document", winner["payload_hash"], True)
        dispatch = PostgresMekoDispatchGate(journal)
        candidate = dispatch.prepare_export(worker, winner["operation"], token)
        self.assertEqual(candidate.payload_hash, winner["payload_hash"])
        self.assertTrue(dispatch.recheck_export(worker, token, candidate))
        with self.assertRaises(AccessDenied):
            dispatch.recheck_export(human, token, candidate)
        with self.assertRaises(AccessDenied):
            dispatch.recheck_export(worker, token, replace(candidate, payload=b"changed"))

        # Concurrent reservations of the same claim yield exactly one committed
        # snapshot even through independently composed journal connections.
        reserve_barrier = Barrier(2, timeout=10)
        def reserve_one(_):
            _, service = compose_journal()
            reserve_barrier.wait()
            try:
                return PostgresMekoDispatchGate(service).reserve_export(worker, winner["operation"], token)
            except Conflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            reserved = list(pool.map(reserve_one, range(2)))
        self.assertEqual([r for r in reserved if r is not None], [candidate])
        with self.assertRaises(Conflict):
            dispatch.reserve_export(worker, winner["operation"], token)

        with owner.transaction() as conn:
            conn.execute(sql.SQL("REVOKE INSERT ON uai_persistence.knowledge_audit FROM {}").format(sql.Identifier(journal_role)))
        try:
            with self.assertRaises(PersistenceError):
                journal.accept_indexed(worker, winner["operation"], token, receipt)
        finally:
            with owner.transaction() as conn:
                conn.execute(sql.SQL("GRANT INSERT ON uai_persistence.knowledge_audit TO {}").format(sql.Identifier(journal_role)))
        self.assertEqual(journal.status(worker, winner["operation"])["state"], "exporting")
        self.assertEqual(journal.accept_indexed(worker, winner["operation"], token, receipt)["state"], "active")
        with self.assertRaises(Conflict):
            dispatch.recheck_export(worker, token, candidate)
        config = MekoConfig(enabled=True, isolated_datapack_approved=True, endpoint=scope.endpoint,
                            tenant="t", project="p", namespace=shared, datapack=scope.datapack,
                            principals=("worker",), query="synthetic rule", documents=(
                                MekoDocument(receipt.document_id, winner["knowledge_id"], 1,
                                             winner["content_hash"], winner["promotion_binding"]),))
        self.assertTrue(journal.mapping_guard(config, worker))
        token = journal.claim(worker, loser["operation"])
        self.assertFalse(journal.mapping_guard(config, worker))
        collision = IndexedReceipt(loser["operation"], scope.datapack, receipt.document_id,
                                   loser["payload_hash"], True)
        self.assertEqual(journal.accept_indexed(worker, loser["operation"], token, collision)["state"], "collision")
        self.assertEqual(journal.status(worker, winner["operation"])["state"], "collision")
        self.assertFalse(journal.mapping_guard(config, worker))
        self.assertEqual(migrator.status()["version"], 18)

        # Recovery review and consumption are separately restricted. The
        # verifier is deliberately synthetic in this disposable CI fixture.
        from platform_core.meko_sync import _hash
        from platform_core.postgres_meko_recovery import RECOVERY_SCHEMA, PostgresMekoRecovery, RecoveryEvidence

        recovery_tables = ("meko_recovery_reviews", "meko_recovery_revocations", "meko_recovery_consumptions")
        with owner.transaction() as conn:
            for table in recovery_tables:
                self.assertEqual(conn.execute("SELECT to_regclass(%s)",
                                              ("uai_persistence."+table,)).fetchone(), (None,))
            for statement in RECOVERY_SCHEMA:
                conn.execute(statement)
            for table in (*journal_tables, *recovery_tables):
                privileges = "SELECT, INSERT" if table in recovery_tables[:2] else "SELECT"
                conn.execute(sql.SQL("GRANT "+privileges+" ON {} TO {}").format(
                    sql.Identifier("uai_persistence", table), sql.Identifier(ROLE)))
            for table in recovery_tables:
                privileges = "SELECT, INSERT" if table == recovery_tables[2] else "SELECT"
                conn.execute(sql.SQL("GRANT "+privileges+" ON {} TO {}").format(
                    sql.Identifier("uai_persistence", table), sql.Identifier(journal_role)))
        for db, statement in (
            (runtime, "INSERT INTO uai_persistence.meko_recovery_consumptions SELECT * FROM uai_persistence.meko_recovery_consumptions WHERE false"),
            (runtime, "INSERT INTO uai_persistence.meko_sync_events SELECT * FROM uai_persistence.meko_sync_events WHERE false"),
            (journal_db, "INSERT INTO uai_persistence.meko_recovery_reviews SELECT * FROM uai_persistence.meko_recovery_reviews WHERE false"),
            (journal_db, "INSERT INTO uai_persistence.meko_recovery_revocations SELECT * FROM uai_persistence.meko_recovery_revocations WHERE false"),
            (journal_db, "DELETE FROM uai_persistence.meko_recovery_consumptions WHERE false"),
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with db.transaction() as conn:
                    conn.execute(statement)

        recovery_scope = replace(claim_scope, datapack="recovery-pack")
        review_service = PostgresMekoExportReviews(PostgresMekoAuthority(runtime, recovery_scope))
        preview = review_service.authority.preview_export(human, ident)
        export_review = review_service.review_export(human, ident, expected_payload_hash=preview["payload_hash"],
                                                     request_key="recovery-export", consent=True)
        recovery_journal = PostgresMekoJournal(PostgresMekoExportReviews(
            PostgresMekoAuthority(journal_db, recovery_scope)))
        target = recovery_journal.stage(worker, export_review)
        op = target["operation"]
        original_token = recovery_journal.claim(worker, op)
        evidence = RecoveryEvidence(IndexedReceipt(op, recovery_scope.datapack, "recovered",
            target["payload_hash"], True), _hash(b"fixture-stopped"), _hash(b"fixture-indexed"))
        def verify(scope, operation, claim_hash, supplied):
            return (scope == recovery_scope and operation == op
                    and claim_hash == _hash(original_token.encode()) and supplied == evidence)
        recovery_reviewer = PostgresMekoRecovery(PostgresMekoJournal(review_service), verify_evidence=verify)
        recovery_id = recovery_reviewer.review(human, op, expected_revision=2, expected_state="exporting",
                                               evidence=evidence, request_key="recovery", consent=True)
        recovery_worker = PostgresMekoRecovery(recovery_journal, verify_evidence=verify)
        with owner.transaction() as conn:
            conn.execute(sql.SQL("REVOKE INSERT ON uai_persistence.knowledge_audit FROM {}").format(
                sql.Identifier(journal_role)))
        try:
            with self.assertRaises(PersistenceError):
                recovery_worker.reconcile(worker, recovery_id, evidence)
        finally:
            with owner.transaction() as conn:
                conn.execute(sql.SQL("GRANT INSERT ON uai_persistence.knowledge_audit TO {}").format(
                    sql.Identifier(journal_role)))
        self.assertEqual(recovery_journal.status(worker, op)["state"], "exporting")
        barrier = Barrier(2, timeout=10)
        def reconcile_one():
            db, _ = compose_journal()
            service = PostgresMekoRecovery(PostgresMekoJournal(PostgresMekoExportReviews(
                PostgresMekoAuthority(db, recovery_scope))), verify_evidence=verify)
            barrier.wait()
            try:
                return service.reconcile(worker, recovery_id, evidence)
            except Conflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            recoveries = list(pool.map(lambda _: reconcile_one(), range(2)))
        self.assertEqual(sum(result is not None for result in recoveries), 1)
        result = recovery_journal.status(worker, op)
        self.assertEqual((result["state"], result["revision"], result["document_id"]), ("active", 4, "recovered"))
        with self.assertRaises(Conflict):
            recovery_journal.accept_indexed(worker, op, original_token, evidence.receipt)
        with owner.transaction(read_only=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.meko_recovery_consumptions").fetchone()[0], 1)
        self.assertEqual(migrator.status()["version"], 18)

        # Candidate deletion: no provider call. Human review and journal
        # claim/receipt writes remain distinct restricted connections.
        from platform_core.meko_sync import DeletedReceipt
        from platform_core.postgres_meko_deletion import DELETE_SCHEMA, PostgresMekoDeletion

        deletion_tables = ("meko_delete_reviews", "meko_delete_revocations",
                           "meko_delete_claims", "meko_delete_receipts")
        with owner.transaction() as conn:
            for table in deletion_tables:
                self.assertEqual(conn.execute("SELECT to_regclass(%s)",
                                              ("uai_persistence."+table,)).fetchone(), (None,))
            for statement in DELETE_SCHEMA:
                conn.execute(statement)
            for table in deletion_tables:
                for role, writable in ((ROLE, table in deletion_tables[:2]),
                                       (journal_role, table in deletion_tables[2:])):
                    conn.execute(sql.SQL("GRANT "+("SELECT, INSERT" if writable else "SELECT")+" ON {} TO {}").format(
                        sql.Identifier("uai_persistence", table), sql.Identifier(role)))
            conn.execute("INSERT INTO uai_persistence.project_retention VALUES ('t','p',30,1,NULL,1)")
        for db, statement in (
            (runtime, "INSERT INTO uai_persistence.meko_delete_claims SELECT * FROM uai_persistence.meko_delete_claims WHERE false"),
            (journal_db, "INSERT INTO uai_persistence.meko_delete_reviews SELECT * FROM uai_persistence.meko_delete_reviews WHERE false"),
            (journal_db, "UPDATE uai_persistence.project_retention SET hold=0 WHERE false"),
            (journal_db, "DELETE FROM uai_persistence.meko_delete_receipts WHERE false"),
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with db.transaction() as conn:
                    conn.execute(statement)

        # Revocation sweep quarantines an already recovered active receipt
        # even under hold, but deletion itself must be denied.
        def verify_deleted(scope, operation, claim_hash, receipt, proof):
            return (scope == recovery_scope and operation == op
                    and claim_hash == _hash(delete_token.encode()) and receipt == deleted_receipt
                    and proof == _hash(b"fixture-deleted"))
        delete_worker = PostgresMekoDeletion(recovery_journal, verify_deleted=verify_deleted)
        delete_reviewer = PostgresMekoDeletion(PostgresMekoJournal(review_service), verify_deleted=verify_deleted)
        review_service.revoke(human, export_review, expected_revision=1)
        self.assertEqual(delete_worker.sweep(human)["quarantined"], 0)
        sweep = delete_worker.sweep(human, execute=True)
        self.assertEqual(sweep["quarantined"], 1)
        self.assertEqual(sweep["items"][0]["disposition"], "retention_policy_blocks_delete")
        self.assertEqual(recovery_journal.status(worker, op)["revision"], 5)
        def approve_delete(key):
            return delete_reviewer.review(human, op, expected_revision=5, expected_document_id="recovered",
                                          request_key=key, consent=True)
        with self.assertRaises(AccessDenied):
            approve_delete("held")
        with owner.transaction() as conn:
            conn.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=2 WHERE tenant_id='t' AND project_id='p'")
        stale = approve_delete("released")
        with owner.transaction() as conn:
            conn.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=3 WHERE tenant_id='t' AND project_id='p'")
        with self.assertRaises(AccessDenied):
            delete_worker.claim(worker, stale)
        with owner.transaction() as conn:
            conn.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=4 WHERE tenant_id='t' AND project_id='p'")
        with self.assertRaises(AccessDenied):
            delete_worker.claim(worker, stale)
        delete_token = delete_worker.claim(worker, approve_delete("released-again"))
        deleted_receipt = DeletedReceipt(op, recovery_scope.datapack, "recovered", True)
        delete_dispatch = PostgresMekoDispatchGate(recovery_journal, deletion=delete_worker)
        target = delete_dispatch.prepare_delete(worker, op, delete_token)
        self.assertEqual(target.document_id, "recovered")
        self.assertTrue(delete_dispatch.recheck_delete(worker, delete_token, target))
        self.assertEqual(delete_dispatch.reserve_delete(worker, op, delete_token), target)
        with self.assertRaises(Conflict):
            delete_dispatch.reserve_delete(worker, op, delete_token)
        with self.assertRaises(AccessDenied):
            delete_dispatch.recheck_delete(worker, delete_token, replace(target, document_id="other"))
        with owner.transaction() as conn:
            conn.execute(sql.SQL("REVOKE INSERT ON uai_persistence.knowledge_audit FROM {}").format(
                sql.Identifier(journal_role)))
        try:
            with self.assertRaises(PersistenceError):
                delete_worker.accept_deleted(worker, op, delete_token, deleted_receipt,
                                             evidence_hash=_hash(b"fixture-deleted"))
        finally:
            with owner.transaction() as conn:
                conn.execute(sql.SQL("GRANT INSERT ON uai_persistence.knowledge_audit TO {}").format(
                    sql.Identifier(journal_role)))
        self.assertEqual(recovery_journal.status(worker, op)["state"], "deleting")
        result = delete_worker.accept_deleted(worker, op, delete_token, deleted_receipt,
                                              evidence_hash=_hash(b"fixture-deleted"))
        self.assertEqual((result["state"], result["revision"]), ("deleted", 7))
        with self.assertRaises(Conflict):
            delete_dispatch.recheck_delete(worker, delete_token, target)
        with owner.transaction(read_only=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.meko_delete_receipts").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.knowledge_items").fetchone()[0], 2)
        self.assertEqual(migrator.status()["version"], 18)

        # Reviewed reconciliation: collision retirement is permanent and
        # uncertain deletion requires independently verified positive evidence.
        from platform_core.postgres_meko_reconciliation import (
            RECONCILIATION_SCHEMA, PostgresMekoReconciliation, ReconciliationEvidence,
        )
        reconcile_tables = ("meko_reconcile_reviews", "meko_reconcile_revocations", "meko_reconcile_consumptions")
        with owner.transaction() as conn:
            for statement in RECONCILIATION_SCHEMA:
                conn.execute(statement)
            for table in reconcile_tables:
                for role, writable in ((ROLE, table in reconcile_tables[:2]),
                                       (journal_role, table == reconcile_tables[2])):
                    conn.execute(sql.SQL("GRANT "+("SELECT, INSERT" if writable else "SELECT")+" ON {} TO {}").format(
                        sql.Identifier("uai_persistence", table), sql.Identifier(role)))
        for db, statement in (
            (runtime, "INSERT INTO uai_persistence.meko_reconcile_consumptions SELECT * FROM uai_persistence.meko_reconcile_consumptions WHERE false"),
            (journal_db, "INSERT INTO uai_persistence.meko_reconcile_reviews SELECT * FROM uai_persistence.meko_reconcile_reviews WHERE false"),
            (journal_db, "DELETE FROM uai_persistence.meko_sync_collisions WHERE false"),
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with db.transaction() as conn:
                    conn.execute(statement)

        collision_evidence = ReconciliationEvidence(_hash(b"fixture-fenced"), _hash(b"fixture-isolated"))
        def verify_collision(s, kind, snapshot, supplied):
            return (s == claim_scope and kind == "collision" and supplied == collision_evidence
                    and bool(snapshot[1]))
        collision_reviewer = PostgresMekoReconciliation(PostgresMekoDeletion(
            PostgresMekoJournal(PostgresMekoExportReviews(PostgresMekoAuthority(runtime, claim_scope))),
            verify_deleted=lambda *_: False), verify_evidence=verify_collision)
        collision_worker = PostgresMekoReconciliation(PostgresMekoDeletion(
            journal, verify_deleted=lambda *_: False), verify_evidence=verify_collision)
        collision_op = winner["operation"]
        collision_row = journal.status(worker, collision_op)
        collision_id = collision_reviewer.review(human, collision_op, kind="collision",
            expected_revision=collision_row["revision"], evidence=collision_evidence, request_key="retire", consent=True)
        self.assertEqual(collision_worker.reconcile(worker, collision_id, collision_evidence)["state"], "collision_retired")
        self.assertEqual(journal.status(worker, loser["operation"])["state"], "collision_retired")
        self.assertFalse(journal.mapping_guard(config, worker))
        with self.assertRaises(AccessDenied):
            journal.stage(worker, first_id)

        # Separate isolated pack for uncertain positive deletion reconciliation.
        reconcile_scope = replace(claim_scope, datapack="uncertain-delete-pack")
        rr = PostgresMekoExportReviews(PostgresMekoAuthority(runtime, reconcile_scope))
        preview = rr.authority.preview_export(human, ident)
        export_id = rr.review_export(human, ident, expected_payload_hash=preview["payload_hash"],
                                     request_key="uncertain-export", consent=True)
        rj = PostgresMekoJournal(PostgresMekoExportReviews(PostgresMekoAuthority(journal_db, reconcile_scope)))
        target = rj.stage(worker, export_id)
        uncertain_op = target["operation"]
        claim = rj.claim(worker, uncertain_op)
        indexed = IndexedReceipt(uncertain_op, reconcile_scope.datapack, "uncertain-document", target["payload_hash"], True)
        rj.accept_indexed(worker, uncertain_op, claim, indexed)
        dr = PostgresMekoDeletion(PostgresMekoJournal(rr), verify_deleted=lambda *_: False)
        dw = PostgresMekoDeletion(rj, verify_deleted=lambda *_: False)
        dw.quarantine(human, uncertain_op, expected_revision=3)
        deletion_id = dr.review(human, uncertain_op, expected_revision=4, expected_document_id="uncertain-document",
                                request_key="uncertain-delete", consent=True)
        claim = dw.claim(worker, deletion_id)
        # Real TLS PostgreSQL journal plus actual MCP SDK over a mock transport.
        # A positive wire observation is not an independent receipt acceptance.
        import asyncio
        import httpx
        from platform_core.postgres_meko_write_gateway import PostgresMekoWriteGateway
        from test_meko_write_gateway import Wire
        from test_postgres_meko_write_gateway import fixture_pin
        fixture_wire = Wire()
        fixture_wire.datapack = reconcile_scope.datapack
        fixture_wire.document = "uncertain-document"
        gateway = PostgresMekoWriteGateway(PostgresMekoDispatchGate(rj, deletion=dw),
            token="fixture-token", upload_prefix="/upload/", conversation_id="conversation",
            contract_pin=fixture_pin(reconcile_scope), contract_approved=True,
            transport_factory=lambda: httpx.MockTransport(fixture_wire.handle))
        observation = asyncio.run(gateway.delete(worker, uncertain_op, claim))
        self.assertEqual(observation, DeletedReceipt(uncertain_op, reconcile_scope.datapack,
                                                     "uncertain-document", True))
        self.assertEqual(rj.status(worker, uncertain_op)["state"], "delete_uncertain")
        with self.assertRaises(Conflict):
            asyncio.run(gateway.delete(worker, uncertain_op, claim))
        self.assertEqual(len(fixture_wire.calls), 1)
        reviewer_gate = PostgresMekoDispatchGate(PostgresMekoJournal(rr))
        progress = reviewer_gate.wire_progress(human, uncertain_op, "delete")
        self.assertEqual([phase for phase, _ in progress["checkpoints"]],
                         ["delete_started", "positive_observation"])
        self.assertEqual(progress["state"], "delete_uncertain")
        with self.assertRaises(AccessDenied):
            reviewer_gate.wire_progress(worker, uncertain_op, "delete")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with runtime.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.meko_wire_checkpoints SELECT * FROM uai_persistence.meko_wire_checkpoints WHERE false")
        evidence = ReconciliationEvidence(_hash(b"fixture-stopped"), _hash(b"fixture-positive"),
            DeletedReceipt(uncertain_op, reconcile_scope.datapack, "uncertain-document", True))
        def verify_uncertain(s, kind, snapshot, supplied):
            return s == reconcile_scope and kind == "deletion" and snapshot[4] == _hash(claim.encode()) and supplied == evidence
        human_service = PostgresMekoReconciliation(dr, verify_evidence=verify_uncertain)
        worker_service = PostgresMekoReconciliation(dw, verify_evidence=verify_uncertain)
        rid = human_service.review(human, uncertain_op, kind="deletion", expected_revision=6, evidence=evidence,
                                   request_key="reconcile", consent=True)
        with owner.transaction() as conn:
            conn.execute(sql.SQL("REVOKE INSERT ON uai_persistence.knowledge_audit FROM {}").format(sql.Identifier(journal_role)))
        try:
            with self.assertRaises(PersistenceError):
                worker_service.reconcile(worker, rid, evidence)
        finally:
            with owner.transaction() as conn:
                conn.execute(sql.SQL("GRANT INSERT ON uai_persistence.knowledge_audit TO {}").format(sql.Identifier(journal_role)))
        self.assertEqual(rj.status(worker, uncertain_op)["state"], "delete_uncertain")
        self.assertEqual(worker_service.reconcile(worker, rid, evidence)["state"], "deleted")
        with self.assertRaises(Conflict):
            worker_service.reconcile(worker, rid, evidence)
        self.assertEqual(migrator.status()["version"], 18)

        # HTTP control uses a distinct maintenance login, not the worker.
        import tempfile
        from pathlib import Path
        from platform_core.context_store import ContextStore
        from platform_core.postgres_api import NativeHumanBindings
        from platform_core.postgres_meko_control_api import create_postgres_meko_control_app
        from test_postgres_meko_control_api import verifier

        maintenance_role = "uai_ci_meko_maintenance"
        maintenance_password = secrets.token_hex(24)
        with owner.transaction() as conn:
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                                 "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}").format(
                                     sql.Identifier(maintenance_role), sql.Literal(maintenance_password)))
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA uai_persistence TO {}").format(
                sql.Identifier(maintenance_role)))
            for table in (*READ, *CANDIDATE, *journal_tables, *deletion_tables, "knowledge_audit"):
                privileges = ("SELECT, INSERT" if table == "meko_sync_events" else
                              "INSERT" if table == "knowledge_audit" else "SELECT")
                conn.execute(sql.SQL("GRANT "+privileges+" ON {} TO {}").format(
                    sql.Identifier("uai_persistence", table), sql.Identifier(maintenance_role)))
        maintenance_dsn = make_conninfo(dsn, user=maintenance_role, password=maintenance_password)
        maintenance = PostgresDatabase(PostgresTarget(DB, maintenance_role),
                                       lambda: psycopg.connect(maintenance_dsn, autocommit=True))
        for db, table in ((runtime, "meko_sync_events"), (maintenance, "meko_export_reviews"),
                          (maintenance, "meko_delete_reviews"), (maintenance, "meko_sync_receipts"),
                          (maintenance, "meko_delete_receipts"), (maintenance, "meko_sync_operations"),
                          (maintenance, "meko_recovery_reviews"), (maintenance, "meko_reconcile_reviews")):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with db.transaction() as conn:
                    conn.execute(sql.SQL("INSERT INTO {} SELECT * FROM {} WHERE false").format(
                        sql.Identifier("uai_persistence", table), sql.Identifier("uai_persistence", table)))

        control_scope = replace(claim_scope, datapack="http-control-pack", dispatch_enabled=False)
        control_worker = PostgresMekoJournal(PostgresMekoExportReviews(
            PostgresMekoAuthority(journal_db, replace(control_scope, dispatch_enabled=True))))
        control_delete = PostgresMekoDeletion(control_worker, verify_deleted=lambda *_: False)
        bindings = NativeHumanBindings({("issuer", "human"): human, ("issuer", "worker"): worker})
        root = f"/v1/projects/p/knowledge/{shared}/meko"

        async def exercise(audit):
            app = create_postgres_meko_control_app(runtime, maintenance, control_scope,
                                                   bindings, verifier(), audit_store=audit)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="https://native.example") as client:
                async def call(method, path, status=200, token="human", **kwargs):
                    response = await client.request(method, root+path,
                        headers={"Authorization": "Bearer "+token}, **kwargs)
                    self.assertEqual(response.status_code, status, response.text)
                    self.assertEqual(response.headers["cache-control"], "no-store")
                    return response.json()

                export = "/exports/"+ident
                await call("GET", export+"/preview", 404, token="worker")
                preview = await call("GET", export+"/preview")
                body = dict(expected_payload_hash=preview["payload_hash"], consent=True, request_key="http-export")
                review = await call("POST", export+"/reviews", 201, json=body)
                self.assertEqual(review, await call("POST", export+"/reviews", 201, json=body))
                staged = control_worker.stage(worker, review["review_id"])
                op = staged["operation"]
                token = control_worker.claim(worker, op)
                control_worker.accept_indexed(worker, op, token, IndexedReceipt(
                    op, control_scope.datapack, "http-document", staged["payload_hash"], True))
                path = "/operations/"+op
                self.assertEqual((await call("GET", path+"/preview"))["state"], "active")
                await call("POST", path+"/quarantine", json={"expected_revision": 3})
                target = await call("GET", path+"/preview")
                self.assertNotIn("http-document", repr(target))
                body = dict(expected_revision=4, expected_document_binding=target["document_binding"],
                            consent=True, request_key="http-delete")
                review = await call("POST", path+"/delete-reviews", 201, json=body)
                await call("POST", "/delete-reviews/"+review["review_id"]+"/revoke")
                with self.assertRaises(AccessDenied):
                    control_delete.claim(worker, review["review_id"])
                result = await call("POST", "/retention/sweep", json={"execute": False})
                self.assertEqual(result["items"][0]["disposition"], "independent_delete_review_required")
                self.assertEqual(control_worker.status(worker, op)["state"], "quarantined")
                await call("POST", path+"/claim", 404)
                # Externally provisioned evidence is independent of the bearer
                # request. Exercise preview pins and review/worker separation.
                from platform_core.postgres_meko_control_api import NativeMekoEvidence
                deletion_review = await call("POST", path+"/delete-reviews", 201,
                                             json={**body, "request_key": "http-delete-again"})
                delete_claim = control_delete.claim(worker, deletion_review["review_id"])
                control_delete.mark_uncertain(worker, op, delete_claim)
                deletion_evidence = ReconciliationEvidence(_hash(b"http-fenced"), _hash(b"http-deleted"),
                    DeletedReceipt(op, control_scope.datapack, "http-document", True))

                def verify_deletion(s, kind, snapshot, supplied):
                    return (s.binding == control_scope.binding and kind == "deletion"
                            and snapshot[4] == _hash(delete_claim.encode()) and supplied == deletion_evidence)

                catalog = NativeMekoEvidence(control_scope, {(op, "deletion"): deletion_evidence},
                    verify_recovery=lambda *_: False, verify_reconciliation=verify_deletion)
                evidence_app = create_postgres_meko_control_app(runtime, maintenance, control_scope,
                    bindings, verifier(), audit_store=audit, evidence=catalog)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=evidence_app),
                                             base_url="https://native.example") as evidence_client:
                    target_path = root+path+"/evidence/deletion"
                    headers = {"Authorization": "Bearer human"}
                    preview_response = await evidence_client.get(target_path+"/preview", headers=headers)
                    self.assertEqual(preview_response.status_code, 200, preview_response.text)
                    target = preview_response.json()
                    self.assertNotIn("http-document", preview_response.text)
                    request = dict(expected_revision=target["revision"], consent=True,
                                   expected_evidence_binding=target["evidence_binding"], request_key="http-reconcile")
                    response = await evidence_client.post(target_path+"/reviews", headers=headers,
                        json={**request, "expected_evidence_binding": _hash(b"forged")})
                    self.assertEqual(response.status_code, 409, response.text)
                    response = await evidence_client.post(target_path+"/reviews", headers=headers, json=request)
                    self.assertEqual(response.status_code, 201, response.text)
                    rid = response.json()["review_id"]
                    response = await evidence_client.post(root+"/evidence/reconciliation/reviews/"+rid+"/revoke",
                                                          headers=headers)
                    self.assertEqual(response.status_code, 200, response.text)
                    reconciler = PostgresMekoReconciliation(control_delete, verify_evidence=verify_deletion)
                    with self.assertRaises(Conflict):
                        reconciler.reconcile(worker, rid, deletion_evidence)
                    response = await evidence_client.post(target_path+"/reviews", headers=headers,
                        json={**request, "request_key": "http-reconcile-again"})
                    self.assertEqual(response.status_code, 201, response.text)
                    self.assertEqual(reconciler.reconcile(worker, response.json()["review_id"],
                                                         deletion_evidence)["state"], "deleted")

                recovery_http_scope = replace(control_scope, datapack="http-recovery-pack")
                reviews = PostgresMekoExportReviews(PostgresMekoAuthority(runtime, recovery_http_scope))
                metadata = reviews.authority.preview_export(human, ident)
                recovery_review = reviews.review_export(human, ident, expected_payload_hash=metadata["payload_hash"],
                                                        request_key="http-recovery-export", consent=True)
                recovery_http_journal = PostgresMekoJournal(PostgresMekoExportReviews(PostgresMekoAuthority(
                    journal_db, replace(recovery_http_scope, dispatch_enabled=True))))
                row = recovery_http_journal.stage(worker, recovery_review)
                recovery_op = row["operation"]
                recovery_claim = recovery_http_journal.claim(worker, recovery_op)
                recovery_evidence = RecoveryEvidence(IndexedReceipt(recovery_op, recovery_http_scope.datapack,
                    "http-recovered-document", row["payload_hash"], True), _hash(b"http-stopped"), _hash(b"http-indexed"))

                def verify_recovery(s, operation, claim, supplied):
                    return (s.binding == recovery_http_scope.binding and operation == recovery_op
                            and claim == _hash(recovery_claim.encode()) and supplied == recovery_evidence)

                catalog = NativeMekoEvidence(recovery_http_scope, {(recovery_op, "recovery"): recovery_evidence},
                    verify_recovery=verify_recovery, verify_reconciliation=lambda *_: False)
                recovery_app = create_postgres_meko_control_app(runtime, maintenance, recovery_http_scope,
                    bindings, verifier(), audit_store=audit, evidence=catalog)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=recovery_app),
                                             base_url="https://native.example") as recovery_client:
                    recovery_path = root+"/operations/"+recovery_op+"/evidence/recovery"
                    response = await recovery_client.get(recovery_path+"/preview", headers=headers)
                    self.assertEqual(response.status_code, 200, response.text)
                    target = response.json()
                    response = await recovery_client.post(recovery_path+"/reviews", headers=headers,
                        json=dict(expected_revision=target["revision"], expected_evidence_binding=target["evidence_binding"],
                                  consent=True, request_key="http-recovery"))
                    self.assertEqual(response.status_code, 201, response.text)
                    recover = PostgresMekoRecovery(recovery_http_journal, verify_evidence=verify_recovery)
                    self.assertEqual(recover.reconcile(worker, response.json()["review_id"], recovery_evidence)["state"],
                                     "active")

        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(exercise(ContextStore(Path(tmp)/"http-audit.sqlite")))
        self.assertEqual(migrator.status()["version"], 18)
