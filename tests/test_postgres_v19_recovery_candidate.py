"""Focused candidate manifest tests; actual archive coverage is in CI."""
import unittest
from types import SimpleNamespace

from platform_core.postgres_recovery_verification import RecoveryVerificationError
from platform_core.postgres_v19_recovery_candidate import (
    _CHAIN, _TABLES, _SEQUENCE, _capture_candidate_connection,
)


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows


class _Connection:
    def __init__(self):
        self.info = SimpleNamespace(server_version=160000)
        self.ledger = [(m.version, m.digest) for m in _CHAIN]
        self.relations = [(table.split(".")[1], "r") for table in _TABLES] + [(_SEQUENCE, "S")]
        self.rows = {"uai_persistence.execution_token_usage": [b"a"*32]}
        self.read_tables = []

    def execute(self, query, params=()):
        if query.startswith("SELECT version,digest"):
            return _Result(self.ledger)
        if "FROM pg_catalog.pg_class" in query:
            return _Result(self.relations)
        if " AS row_digest FROM " in query:
            table = query.split(" AS row_digest FROM ")[1].split(" AS t")[0]
            self.read_tables.append(table)
            return _Result([(row,) for row in self.rows.get(table, [])[:params[0]]])
        if query.startswith("SET LOCAL "):
            return _Result([])
        raise AssertionError(query)


class V19RecoveryCandidateTests(unittest.TestCase):
    def setUp(self):
        self.conn = _Connection()
        self.key = b"k"*32

    def capture(self):
        return _capture_candidate_connection(self.conn, self.key)

    def test_all_tables_and_usage_changes_are_authenticated(self):
        baseline = self.capture()
        self.assertEqual(baseline.version, 19)
        self.assertEqual(set(self.conn.read_tables), set(_TABLES))
        self.assertEqual(baseline, self.capture())
        self.conn.rows["uai_persistence.execution_token_usage"] = [b"b"*32]
        self.assertNotEqual(baseline.digest, self.capture().digest)
        self.conn.rows["uai_persistence.execution_token_usage"] = []
        self.assertNotEqual(baseline.digest, self.capture().digest)
        self.assertNotEqual(baseline.digest, _capture_candidate_connection(self.conn, b"x"*32).digest)

    def test_wrong_ledger_and_missing_or_extra_relations_rejected(self):
        self.conn.ledger.pop()
        with self.assertRaisesRegex(RecoveryVerificationError, "ledger mismatch"):
            self.capture()
        self.conn.ledger.append((19, _CHAIN[-1].digest))
        self.conn.relations.remove(("execution_token_usage", "r"))
        with self.assertRaisesRegex(RecoveryVerificationError, "relation inventory mismatch"):
            self.capture()
        self.conn.relations.append(("execution_token_usage", "r"))
        self.conn.relations.append(("unexpected", "r"))
        with self.assertRaisesRegex(RecoveryVerificationError, "relation inventory mismatch"):
            self.capture()

    def test_bounds_and_bad_row_digests_fail_closed(self):
        self.conn.rows["uai_persistence.execution_token_usage"] = [b"a"*32, b"b"*32]
        with self.assertRaisesRegex(RecoveryVerificationError, "row limit"):
            _capture_candidate_connection(self.conn, self.key, 1)
        self.conn.rows["uai_persistence.execution_token_usage"] = [b"invalid"]
        with self.assertRaisesRegex(RecoveryVerificationError, "row digest"):
            self.capture()
        for key, rows in ((b"short", 1), (self.key, 0), (self.key, True)):
            with self.assertRaises(ValueError):
                _capture_candidate_connection(self.conn, key, rows)
