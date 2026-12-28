"""Offline lease rehearsal history and manifest contracts."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from platform_core.postgres_recovery_verification import RecoveryVerificationError
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE
from platform_core.postgres_supervisor_lease_profile import (
    LeaseRehearsalManifest, _validate_history, verify_lease_manifest,
    install_lease_rehearsal, _LeaseRole,
)
from platform_core.postgres_runtime_role import RuntimeRoleError
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget


def row(generation, token, state, actor, recorded, expiry, worker="worker"):
    return ("tenant", "project", worker, generation, token*32, state, actor, recorded, expiry)


class LeaseProfileTests(unittest.TestCase):
    def setUp(self):
        self.first = row(1,"a","acquired","worker",100.,130.)
        self.renew = row(2,"b","renewed","worker",120.,150.)
        self.release = row(3,"b","released","worker",130.,150.)
        self.recover = row(2,"a","recovered","reviewer",130.,130.)

    def test_terminal_histories(self):
        _validate_history([])
        _validate_history([self.first,self.renew,self.release])
        _validate_history([self.first,self.recover])
        _validate_history([self.first,self.recover,
                           row(3,"c","acquired","worker",140.,170.),
                           row(4,"c","released","worker",141.,170.)])

    def test_reject_unresolved_and_discontinuous(self):
        for history in ([self.first],[self.first,self.renew],
                        [self.first, self.release],[self.recover],
                        [self.first,replace_tuple(self.recover,6,"worker")],
                        [self.first,replace_tuple(self.recover,7,129.)],
                        [self.first,self.recover,row(3,"a","acquired","worker",140.,170.)]):
            with self.subTest(history=history), self.assertRaises(RecoveryVerificationError):
                _validate_history(history)

    def test_expiry_token_and_clock_boundaries(self):
        for altered in (row(2,"a","renewed","worker",120.,150.),
                        row(2,"b","renewed","worker",130.,160.),
                        row(2,"b","released","worker",120.,130.),
                        row(2,"a","released","worker",99.,130.),
                        row(2,"a","released","worker",130.,130.)):
            with self.assertRaises(RecoveryVerificationError):
                _validate_history([self.first,altered])

    def test_manifest_exact_digest_and_distinct_type(self):
        expected=LeaseRehearsalManifest(CANDIDATE.digest,16,"a"*64)
        with patch("platform_core.postgres_supervisor_lease_profile.capture_lease_manifest",
                   return_value=expected) as capture:
            self.assertEqual(verify_lease_manifest(None,expected,key=b"x"*32,writers_fenced=True),expected)
            capture.assert_called_once_with(None,key=b"x"*32,writers_fenced=True,max_rows=100000)
            for mismatch in (replace(expected,digest="b"*64),replace(expected,server_major=17)):
                with self.assertRaises(RecoveryVerificationError):
                    verify_lease_manifest(None,mismatch,key=b"x"*32,writers_fenced=True)
            with self.assertRaises(ValueError):
                verify_lease_manifest(None,replace(expected,candidate_digest="wrong"),key=b"x"*32)

    def test_explicit_installer_and_nonactivation(self):
        db=PostgresDatabase(PostgresTarget("isolated","owner"),lambda: self.fail("unexpected connection"))
        for options in ({}, {"isolated":True}, {"isolated":True,"writers_fenced":True,"expected_digest":"bad"}):
            args={"expected_digest":CANDIDATE.digest}|options
            with self.assertRaises(ValueError):
                install_lease_rehearsal(db,"runtime",**args)
        profile=_LeaseRole(db,"runtime")
        with self.assertRaises(RuntimeRoleError):
            profile.configure(execute=True)
        with self.assertRaises(RuntimeRoleError):
            profile.verify_runtime()
        self.assertEqual(profile._profile(18)[0]["supervisor_lease_events"],("SELECT","INSERT"))
        with self.assertRaises(RuntimeRoleError):
            profile._profile(19)


def replace_tuple(row,index,value):
    return row[:index]+(value,)+row[index+1:]
