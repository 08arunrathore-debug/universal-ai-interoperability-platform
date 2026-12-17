import unittest

from platform_core.postgres_billing_schema_candidate import _TABLES
from platform_core.postgres_v20_billing_service_profiles import billing_service_profile


class BillingServiceProfileTests(unittest.TestCase):
    def test_exact_read_only_profiles(self):
        for name, expected in (
            ("billing-metadata", {"billing_invoice_imports","billing_settled_usage"}),
            ("billing-evidence", {"billing_invoice_imports","billing_settled_usage",
                                  "billing_evidence_bundles","billing_settlement_decisions"}),
        ):
            with self.subTest(name=name):
                tables, sequence = billing_service_profile(name)
                self.assertEqual(set(tables), {t.split(".")[1] for t in _TABLES})
                self.assertEqual(sequence, ())
                self.assertEqual({t for t,p in tables.items() if p}, expected)
                self.assertTrue(all(p in ((),("SELECT",)) for p in tables.values()))
                tables.clear()
                self.assertTrue(billing_service_profile(name)[0])
        with self.assertRaises(ValueError):
            billing_service_profile("billing-writer")
