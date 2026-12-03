from pathlib import Path
import sqlite3
import tempfile
import unittest

from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import AccessDenied, ContextStore, NotFound, Principal
from platform_core.model_gateway import LocalModelTarget, ModelRegistry


class AgentRegistryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "agents.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "user", "writer")
        self.principal = Principal("tenant", "user")
        self.models = ModelRegistry(self.store)
        self.models.provision("tenant", "project", "local", LocalModelTarget("llama3.2:latest", "a" * 64))
        self.agents = AgentRegistry(self.models)

    def test_capability_subset_and_project_model_binding(self):
        self.agents.provision("tenant", "project", "planner", "local", ["plan", "text.generate"])
        with self.store._connect() as db:
            resolved = self.agents.resolve(db, self.principal, "project", "planner", ["plan"], write=True)
            self.assertEqual(resolved["model_id"], "local")
            with self.assertRaises(AccessDenied): self.agents.resolve(db, self.principal, "project", "planner", ["review"])
        with self.assertRaises(sqlite3.IntegrityError):
            self.agents.provision("tenant", "project", "planner", "local", ["review"])
        reopened = AgentRegistry(ModelRegistry(ContextStore(self.store.path)))
        self.assertEqual(reopened.list(self.principal, "project")["items"][0]["capabilities"], ["plan", "text.generate"])

    def test_current_agent_model_and_membership_revocation(self):
        self.agents.provision("tenant", "project", "agent", "local", ["text.generate"])
        self.agents.set_enabled("tenant", "project", "agent", False)
        with self.store._connect() as db, self.assertRaises(NotFound):
            self.agents.resolve(db, self.principal, "project", "agent", ["text.generate"])
        self.agents.set_enabled("tenant", "project", "agent", True)
        self.models.set_enabled("tenant", "project", "local", False)
        with self.store._connect() as db, self.assertRaises(NotFound):
            self.agents.resolve(db, self.principal, "project", "agent", ["text.generate"])
        self.store.set_membership("tenant", "project", "user", None)
        with self.assertRaises(AccessDenied): self.agents.list(self.principal, "project")

    def test_tenant_isolation_pagination_and_capability_validation(self):
        for invalid in ([], ["shell.execute"], ["plan", "plan"], "plan"):
            with self.assertRaises(ValueError): self.agents.provision("tenant", "project", "invalid", "local", invalid)
        for agent in ("one", "two", "three"):
            self.agents.provision("tenant", "project", agent, "local", ["text.generate"])
        first = self.agents.list(self.principal, "project", limit=2)
        second = self.agents.list(self.principal, "project", limit=2, after=first["next_cursor"])
        self.assertEqual(len(first["items"] + second["items"]), 3)
        self.store.provision_project("other", "project")
        self.store.set_membership("other", "project", "user", "writer")
        self.assertEqual(self.agents.list(Principal("other", "user"), "project")["items"], [])
        with self.assertRaises(NotFound):
            self.agents.provision("other", "project", "agent", "local", ["text.generate"])
