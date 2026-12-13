"""Recovery readiness is evidence assessment, not activation authority."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from platform_core.postgres_recovery_readiness import (
    EvidenceCheck, RecoveryObjectives, RecoveryObservation, assess_recovery, _REQUIRED,
)


class RecoveryReadinessTests(unittest.TestCase):
    def setUp(self):
        self.incident=datetime(2026,12,13,8,0,tzinfo=timezone.utc)
        self.observation=RecoveryObservation(
            environment="production_drill",archive_digest="a"*64,manifest_digest="b"*64,
            source_database="source",target_database="target",
            operator="operator",reviewer="reviewer",incident_at=self.incident,
            restore_started_at=self.incident+timedelta(seconds=10),
            checkpoint_at=self.incident-timedelta(seconds=60),
            held_verified_at=self.incident+timedelta(seconds=40),
            release_verified_at=self.incident+timedelta(seconds=90),
            service_restored_at=self.incident+timedelta(seconds=120),
            evidence=tuple(EvidenceCheck(name,True,"c"*64) for name in _REQUIRED))
        self.objectives=RecoveryObjectives(120,60)

    def assess(self,**changes):
        return assess_recovery(replace(self.observation,**changes),self.objectives)

    def test_complete_record_measures_end_to_end_not_just_database(self):
        report=self.assess()
        self.assertEqual(report["metrics"]["restore_to_verified_hold_seconds"],30)
        self.assertEqual(report["metrics"]["held_to_verified_release_seconds"],50)
        self.assertEqual(report["metrics"]["incident_to_verified_release_seconds"],90)
        self.assertEqual(report["metrics"]["observed_rto_seconds"],120)
        self.assertEqual(report["metrics"]["observed_rpo_seconds"],60)
        self.assertTrue(report["metrics"]["rto_met"])
        self.assertTrue(report["metrics"]["rpo_met"])
        self.assertTrue(report["eligible_for_independent_acceptance_review"])
        self.assertFalse(report["external_evidence_verified"])
        self.assertFalse(report["activation_allowed"])
        self.assertFalse(report["production_activated"])

    def test_ci_or_staging_never_qualifies_for_production_review(self):
        for environment in ("ci","staging"):
            with self.subTest(environment=environment):
                report=self.assess(environment=environment)
                self.assertIn("nonproduction_environment",report["blockers"])
                self.assertFalse(report["eligible_for_independent_acceptance_review"])

    def test_missing_milestones_not_counted_as_zero(self):
        report=self.assess(checkpoint_at=None,service_restored_at=None,
                           evidence=())
        self.assertIsNone(report["metrics"]["observed_rto_seconds"])
        self.assertIsNone(report["metrics"]["observed_rpo_seconds"])
        self.assertIsNone(report["metrics"]["rto_met"])
        self.assertIsNone(report["metrics"]["rpo_met"])
        self.assertEqual(report["missing_evidence"],sorted(_REQUIRED))
        self.assertIn("unverified_recovery_objective",report["blockers"])
        self.assertFalse(report["eligible_for_independent_acceptance_review"])

    def test_failed_or_missing_evidence_blocks_and_suppresses_unverified_metrics(self):
        evidence=tuple(replace(item,passed=False) if item.name=="archive_authentication"
                       else item for item in self.observation.evidence if item.name!="service_health")
        report=self.assess(evidence=evidence)
        self.assertEqual(report["failed_evidence"],["archive_authentication"])
        self.assertEqual(report["missing_evidence"],["service_health"])
        self.assertIsNone(report["metrics"]["observed_rto_seconds"])
        self.assertIsNone(report["metrics"]["observed_rpo_seconds"])
        self.assertFalse(report["eligible_for_independent_acceptance_review"])

    def test_fractional_overrun_is_not_rounded_down(self):
        report=self.assess(service_restored_at=self.observation.service_restored_at+
                           timedelta(microseconds=1),checkpoint_at=self.observation.checkpoint_at-
                           timedelta(microseconds=1))
        self.assertEqual(report["metrics"]["observed_rto_seconds"],121)
        self.assertEqual(report["metrics"]["observed_rpo_seconds"],61)
        self.assertFalse(report["metrics"]["rto_met"])
        self.assertFalse(report["metrics"]["rpo_met"])
        self.assertIn("objective_exceeded",report["blockers"])

    def test_invalid_chronology_and_missing_intermediate_milestones_rejected(self):
        for changes in (
            {"incident_at":self.incident.replace(tzinfo=None)},
            {"restore_started_at":self.incident-timedelta(seconds=1)},
            {"checkpoint_at":self.incident+timedelta(seconds=1)},
            {"held_verified_at":None},
            {"release_verified_at":None},
            {"service_restored_at":self.incident},
        ):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.assess(**changes)

    def test_invalid_evidence_and_objectives_rejected(self):
        for changes in (
            {"archive_digest":"bad"},{"reviewer":"OPERATOR"},{"environment":"unknown"},
            {"target_database":"source"},{"source_database":"invalid name"},
            {"evidence":self.observation.evidence[:1]*2},{"evidence":[]},
        ):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.assess(**changes)
        for value in (-1,True,1.2,10**10):
            with self.subTest(value=value),self.assertRaises(ValueError):
                RecoveryObjectives(value,60)
        with self.assertRaises(ValueError):
            EvidenceCheck("unrecognized",True,"a"*64)
        with self.assertRaises(ValueError):
            EvidenceCheck("service_health",1,"a"*64)

    def test_record_fingerprint_reproducible_and_binds_evidence(self):
        first=self.assess()
        reversed_order=self.assess(evidence=tuple(reversed(self.observation.evidence)))
        self.assertEqual(first,reversed_order)
        self.assertEqual(len(first["record_digest"]),64)
        self.assertNotEqual(first["record_digest"],self.assess(archive_digest="d"*64)["record_digest"])
        offset=timezone(timedelta(hours=5,minutes=30))
        self.assertEqual(first,self.assess(incident_at=self.incident.astimezone(offset)))
