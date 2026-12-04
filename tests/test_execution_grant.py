from copy import deepcopy
import time
import unittest
from unittest.mock import patch
from platform_core.execution_grant import ExecutionGrants, InvalidExecutionGrant

class ExecutionGrantTests(unittest.TestCase):

    def setUp(self):
        self.grants = ExecutionGrants(b'a' * 32)
        self.claims = {'tenant_id': 'tenant', 'project_id': 'project', 'user_id': 'user', 'task_id': 'task', 'revision': 2, 'runtime_seconds': 60}

    def test_valid_grant_and_tampering_every_bound_field(self):
        ticket = self.grants.issue(self.claims)
        self.assertEqual(self.grants.verify(ticket), self.claims)
        for field in self.claims:
            modified = deepcopy(ticket)
            modified['claims'][field] = 3 if field == 'revision' else 30 if field == 'runtime_seconds' else 'other'
            with self.assertRaises(InvalidExecutionGrant):
                self.grants.verify(modified)
        with self.assertRaises(InvalidExecutionGrant):
            ExecutionGrants(b'b' * 32).verify(ticket)

    def test_expiry_future_dates_and_malformed_values_fail_closed(self):
        with patch('platform_core.execution_grant.time.time', return_value=time.time() - 301):
            expired = self.grants.issue(self.claims)
        with self.assertRaises(InvalidExecutionGrant):
            self.grants.verify(expired)
        with patch('platform_core.execution_grant.time.time', return_value=time.time() + 60):
            future = self.grants.issue(self.claims)
        with self.assertRaises(InvalidExecutionGrant):
            self.grants.verify(future)
        ticket = self.grants.issue(self.claims)
        for malformed in (None, {}, {**ticket, 'token': 'forbidden'}, {'claims': [], 'signature': 'a' * 64}):
            with self.assertRaises(InvalidExecutionGrant):
                self.grants.verify(malformed)
        with self.assertRaises(ValueError):
            ExecutionGrants(b'short')
