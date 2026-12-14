"""Strict native admin inventory, immutable authority and minimal SQL profile."""
import json
from pathlib import Path
import tempfile
import unittest

from platform_core.context_store import Principal
from platform_core.native_content_service import load_config as load_content
from platform_core.native_deployment import DeploymentError
from platform_core.native_project_admin_service import load_config
from platform_core.postgres_project_admin import _admins
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import ProjectAdminRuntimeRole, RuntimeRoleError


class ProjectAdminTests(unittest.TestCase):
    def test_role_has_no_existing_membership_or_identity_mutation(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        role=ProjectAdminRuntimeRole(db,"admin")
        tables,sequence=role._profile(18)
        self.assertEqual({name for name,perms in tables.items() if "INSERT" in perms},
                         {"projects","memberships","project_access_policies","audit_events"})
        self.assertFalse(any(set(perms)&{"UPDATE","DELETE","TRUNCATE"} for perms in tables.values()))
        self.assertEqual(tables["context_revisions"],())
        self.assertEqual(tables["connector_credentials"],())
        self.assertEqual(sequence,("USAGE",))
        with self.assertRaises(RuntimeRoleError):
            role._profile(17)

    def test_explicit_admin_allowlist(self):
        actor=Principal("t","u")
        self.assertEqual(_admins(frozenset((actor,))),frozenset((actor,)))
        for invalid in (set((actor,)),frozenset(),frozenset(("u",))):
            with self.assertRaises(ValueError):
                _admins(invalid)

    def test_dedicated_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def file(name,body="fixture"):
                p=root/name
                p.write_text(body)
                p.chmod(0o600)
                return str(p)
            obj={"version":1,"port":8780,"database":"fixture","host":"db.example","db_port":5432,
                "db_ca":file("ca"),"roles":{"project-admin":{"role":"admin_role","password_file":file("db-secret")}},
                "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
                "client_id":"fixture","client_secret_file":file("oauth"),"audience":"admin",
                "identities":[{"subject":"admin","tenant":"tenant","user":"admin"}],
                "certificate":file("cert"),"key":file("key"),"audit_path":file("audit"),"monitor_interval":5}
            def config(): return file("config.json",json.dumps(obj))
            self.assertEqual(load_config(config()).roles[0][0],"project-admin")
            with self.assertRaises(DeploymentError):
                load_content(config())
            obj["roles"]["context"]={"role":"context_role","password_file":file("context-secret")}
            with self.assertRaises(DeploymentError):
                load_config(config())
            del obj["roles"]["context"]
            obj["client_ca"]=file("client-ca")
            with self.assertRaises(DeploymentError):
                load_config(config())
