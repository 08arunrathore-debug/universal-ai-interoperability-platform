"""Read-only recovery reconciliation tests."""
from copy import deepcopy
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_reconciliation import (
    reconcile, _fingerprint, _bounded, _schema_fingerprint,
)
from platform_core.recovery import RecoveryError


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.reference = PostgresDatabase(PostgresTarget("reference","owner"),Mock())
        self.restored = PostgresDatabase(PostgresTarget("restored","owner"),Mock())
        self.expected = {"major":16,"schema":{"columns":"same","indexes":"same"},
                         "privileges":{"column":"same","routine":"same"},
                         "nonowner_grants":0,"sequence_safe":True,
                         "sequence_next":1,"sequence_minimum":1,"sequence_exhausted":False}
        self.actual = deepcopy(self.expected)
        self.actual.update(sequence_next=100,sequence_minimum=80)
        p = patch("platform_core.postgres_recovery_reconciliation._snapshot",
                  side_effect=lambda database,reference: self.expected if reference else self.actual)
        self.snapshot = p.start()
        self.addCleanup(p.stop)

    def inspect(self):
        return reconcile(self.restored,self.reference,isolated=True)

    def test_clean_never_authorizes_activation(self):
        report=self.inspect()
        self.assertTrue(report["reconciled"])
        self.assertFalse(report["activation_allowed"])
        self.assertEqual(report["sequence_next"],100)
        self.assertEqual(report["sequence_minimum"],80)
        self.snapshot.assert_any_call(self.reference,reference=True)
        self.snapshot.assert_any_call(self.restored,reference=False)

    def test_independent_drift_categories_and_unsafe_sequence(self):
        self.actual["schema"]["indexes"]="changed"
        self.actual["privileges"]["column"]="changed"
        self.actual.update(nonowner_grants=1,sequence_safe=False,sequence_next=1)
        report=self.inspect()
        self.assertEqual(report["schema_drift"],["indexes"])
        self.assertEqual(report["privilege_drift"],["column"])
        self.assertEqual(report["unexpected_nonowner_grants"],1)
        self.assertFalse(report["reconciled"])

    def test_unsafe_reference_or_different_server_rejected(self):
        self.expected["nonowner_grants"]=1
        with self.assertRaises(RecoveryError):
            self.inspect()
        self.expected["nonowner_grants"]=0
        self.expected["sequence_safe"]=False
        with self.assertRaises(RecoveryError):
            self.inspect()
        self.expected["sequence_safe"]=True
        self.actual["major"]=17
        with self.assertRaises(RecoveryError):
            self.inspect()

    def test_explicit_isolation_and_distinct_database_required(self):
        for target,flag in ((self.restored,False),(self.reference,True)):
            with self.assertRaises(ValueError):
                reconcile(target,self.reference,isolated=flag)
        self.snapshot.assert_not_called()

    def test_failure_redacts_details_and_does_not_retry(self):
        self.snapshot.side_effect=RuntimeError("sensitive catalog data")
        with self.assertRaises(RecoveryError) as caught:
            self.inspect()
        self.assertNotIn("sensitive",str(caught.exception))
        self.snapshot.assert_called_once()


class CatalogTests(unittest.TestCase):
    def test_order_independent_fingerprint_detects_duplicates(self):
        rows=[("a",True,None),("b",False,7)]
        self.assertEqual(_fingerprint(rows),_fingerprint(rows[::-1]))
        self.assertNotEqual(_fingerprint(rows),_fingerprint(rows+[rows[0]]))
        self.assertNotEqual(_fingerprint(rows),_fingerprint([("a",False,None),rows[1]]))

    def test_catalog_limit_fails_closed(self):
        conn=Mock()
        conn.execute.return_value.fetchall.return_value=[("row",)]*20001
        with self.assertRaises(RecoveryError):
            _bounded(conn,"SELECT 1")
        conn.execute.assert_called_once_with("SELECT * FROM (SELECT 1) AS inventory LIMIT 20001")


    def test_exact_vector_check_dump_restore_equivalence(self):
        metadata = ("knowledge_vectors", "knowledge_vectors_embedding_check",
                    "c", True, False, False)
        nested = ("CHECK ((((uai_persistence.vector_dims(embedding) >= 1) AND "
                  "(uai_persistence.vector_dims(embedding) <= 4096)) AND "
                  "(uai_persistence.vector_norm(embedding) > (0)::double precision)))")
        flat = ("CHECK (((uai_persistence.vector_dims(embedding) >= 1) AND "
                "(uai_persistence.vector_dims(embedding) <= 4096) AND "
                "(uai_persistence.vector_norm(embedding) > (0)::double precision)))")
        expected = _schema_fingerprint("constraints", [(*metadata, nested)])
        self.assertEqual(expected, _schema_fingerprint("constraints", [(*metadata, flat)]))
        for changed in (flat.replace("4096", "4095"),
                        flat.replace(" >= 1", " >= 0"),
                        flat.replace(" > (0)", " >= (0)"),
                        flat.replace(" AND ", " OR ", 1)):
            self.assertNotEqual(expected, _schema_fingerprint("constraints", [(*metadata, changed)]))
        self.assertNotEqual(expected, _schema_fingerprint("constraints", [
            (*metadata[:3], False, *metadata[4:], flat)]))
        renamed = ("knowledge_vectors", "different_check", *metadata[2:])
        self.assertNotEqual(
            _schema_fingerprint("constraints", [(*renamed, nested)]),
            _schema_fingerprint("constraints", [(*renamed, flat)]))
        self.assertNotEqual(expected, _schema_fingerprint("constraints", []))
        self.assertNotEqual(expected, _schema_fingerprint("constraints", [(*metadata, flat)]*2))
