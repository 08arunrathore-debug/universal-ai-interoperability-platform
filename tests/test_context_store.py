import hashlib
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal


class ContextStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "contexts.sqlite"
        self.store = ContextStore(self.path)
        self.writer = Principal("tenant-a", "alice")
        self.viewer = Principal("tenant-a", "bob")
        self.store.provision_project("tenant-a", "shared")
        self.store.set_membership("tenant-a", "shared", "alice", "writer")
        self.store.set_membership("tenant-a", "shared", "bob", "viewer")

    def test_revisions_are_immutable_and_metadata_is_server_derived(self):
        first = self.store.publish(self.writer, "shared", "decision", "hello")
        second = self.store.publish(self.writer, "shared", "new decision", "world",
                                    context_id=first["context_id"], expected_version=1)
        self.assertEqual(first["author"], "alice")
        self.assertEqual(first["content_hash"], "sha256:" + hashlib.sha256(b"hello").hexdigest())
        self.assertEqual((second["version"], second["previous_version"]), (2, 1))
        self.assertEqual(self.store.get(self.viewer, "shared", first["context_id"], version=1), first)
        self.assertEqual(self.store.get(self.viewer, "shared", first["context_id"]), second)
        listed = self.store.list_latest(self.viewer, "shared")
        self.assertEqual(listed, [{key: value for key, value in second.items() if key != "content"}])
        with self.assertRaises(Conflict):
            self.store.publish(self.writer, "shared", "stale", "bad", context_id=first["context_id"], expected_version=1)
        self.assertEqual(self.store.get(self.writer, "shared", first["context_id"]), second)

    def test_membership_is_tenant_and_project_scoped_and_revocable(self):
        item = self.store.publish(self.writer, "shared", "decision", "private")
        with self.assertRaises(AccessDenied):
            self.store.publish(self.viewer, "shared", "decision", "cannot write")
        other = Principal("tenant-b", "alice")
        self.store.provision_project("tenant-b", "shared")
        self.store.set_membership("tenant-b", "shared", "alice", "writer")
        with self.assertRaises(NotFound):
            self.store.get(other, "shared", item["context_id"])
        self.assertEqual(self.store.list_latest(other, "shared"), [])
        self.store.provision_project("tenant-a", "other")
        self.store.set_membership("tenant-a", "other", "alice", "writer")
        with self.assertRaises(NotFound):
            self.store.get(self.writer, "other", item["context_id"])
        self.store.set_membership("tenant-a", "shared", "bob", None)
        for operation in (lambda: self.store.get(self.viewer, "shared", item["context_id"]),
                          lambda: self.store.list_latest(self.viewer, "shared"),
                          lambda: self.store.publish(self.viewer, "shared", "x", "y")):
            with self.assertRaises(AccessDenied):
                operation()
        self.store.set_membership("tenant-a", "shared", "alice", "viewer")
        with self.assertRaises(AccessDenied):
            self.store.publish(self.writer, "shared", "x", "y", context_id=item["context_id"], expected_version=1)

    def test_competing_writes_have_one_winner(self):
        item = self.store.publish(self.writer, "shared", "initial", "first")
        barrier = threading.Barrier(2)
        def update(content):
            store = ContextStore(self.path)
            barrier.wait()
            try:
                return store.publish(self.writer, "shared", "change", content,
                                     context_id=item["context_id"], expected_version=1)["version"]
            except Conflict:
                return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(update, ["one", "two"]))
        self.assertCountEqual(results, [2, "conflict"])
        self.assertEqual(self.store.get(self.writer, "shared", item["context_id"])["version"], 2)

    def test_validation_and_absent_membership(self):
        with self.assertRaises(ValueError):
            self.store.publish(self.writer, "shared", "", "content")
        with self.assertRaises(ValueError):
            self.store.publish(self.writer, "shared", "title", "x" * (1024 * 1024 + 1))
        with self.assertRaises(ValueError):
            self.store.list_latest(self.writer, "shared", limit=101)
        with self.assertRaises(ValueError):
            self.store.get(self.writer, "shared", "ctx", version=2**63)
        with self.assertRaises(ValueError):
            self.store.publish(self.writer, "shared", "title", "body", context_id="ctx", expected_version=2**63 - 1)
        with self.assertRaises(AccessDenied):
            self.store.list_latest(Principal("tenant-a", "stranger"), "shared")
        with self.assertRaises(AccessDenied):
            self.store.list_latest(None, "shared")

    def test_search_is_literal_scoped_and_only_matches_current_revision(self):
        first = self.store.publish(self.writer, "shared", "Old", "SECRET old text")
        self.store.publish(self.writer, "shared", "Current", "Progress is 100%_done",
                           context_id=first["context_id"], expected_version=1)
        self.assertEqual(self.store.search(self.viewer, "shared", "secret"), [])
        matches = self.store.search(self.viewer, "shared", "%_")
        self.assertEqual([m["context_id"] for m in matches], [first["context_id"]])
        self.assertNotIn("content", matches[0])
        self.assertEqual(self.store.search(self.viewer, "shared", "' OR 1=1 --"), [])
        self.store.provision_project("tenant-a", "other")
        self.store.set_membership("tenant-a", "other", "alice", "writer")
        self.store.publish(self.writer, "other", "private", "find-only-in-other")
        self.assertEqual(self.store.search(self.writer, "shared", "find-only-in-other"), [])
        self.store.provision_project("tenant-b", "shared")
        self.store.set_membership("tenant-b", "shared", "alice", "writer")
        self.store.publish(Principal("tenant-b", "alice"), "shared", "private", "other-tenant")
        self.assertEqual(self.store.search(self.writer, "shared", "other-tenant"), [])
        self.store.set_membership("tenant-a", "shared", "bob", None)
        with self.assertRaises(AccessDenied):
            self.store.search(self.viewer, "shared", "Current")
        for query in ("", " " , "x" * 257):
            with self.assertRaises(ValueError):
                self.store.search(self.writer, "shared", query)

    def test_search_is_not_limited_to_first_page_of_contexts(self):
        old = self.store.publish(self.writer, "shared", "needle", "old item")
        for _ in range(100):
            self.store.publish(self.writer, "shared", "other", "new item")
        self.assertNotIn(old["context_id"], [r["context_id"] for r in self.store.list_latest(self.writer, "shared")])
        self.assertEqual(self.store.search(self.writer, "shared", "needle")[0]["context_id"], old["context_id"])

    def test_search_pages_are_project_scoped_and_recheck_access(self):
        first = self.store.publish(self.writer, "shared", "shared needle", "content")
        second = self.store.publish(self.writer, "shared", "shared needle", "content")
        self.store.provision_project("tenant-a", "other")
        self.store.set_membership("tenant-a", "other", "alice", "writer")
        self.store.publish(self.writer, "other", "shared needle", "private")
        page = self.store.search_page(self.viewer, "shared", "needle", limit=1)
        self.assertIsNotNone(page["next_cursor"])
        following = self.store.search_page(self.viewer, "shared", "needle", limit=1, after=page["next_cursor"])
        self.assertEqual({page["items"][0]["context_id"], following["items"][0]["context_id"]}, {first["context_id"], second["context_id"]})
        self.assertIsNone(following["next_cursor"])
        self.store.set_membership("tenant-a", "shared", "bob", None)
        with self.assertRaises(AccessDenied):
            self.store.search_page(self.viewer, "shared", "needle", limit=1, after=page["next_cursor"])

    def test_list_projects_is_principal_scoped_paginated_and_revocable(self):
        for project in ("alpha", "beta", "private"):
            self.store.provision_project("tenant-a", project)
        for project in ("alpha", "beta"):
            self.store.set_membership("tenant-a", project, "alice", "viewer")
        self.store.set_membership("tenant-a", "private", "bob", "writer")
        self.store.provision_project("tenant-b", "foreign")
        self.store.set_membership("tenant-b", "foreign", "alice", "writer")
        first = self.store.list_projects(self.writer, limit=1)
        self.assertEqual(first, {"items": [{"project_id": "alpha", "role": "viewer"}], "next_cursor": "alpha"})
        self.store.set_membership("tenant-a", "beta", "alice", None)
        second = self.store.list_projects(self.writer, limit=1, after=first["next_cursor"])
        self.assertEqual(second, {"items": [{"project_id": "shared", "role": "writer"}], "next_cursor": None})
        self.assertEqual(self.store.list_projects(Principal("tenant-a", "nobody"))["items"], [])
        self.assertEqual(self.store.list_projects(Principal("tenant-b", "alice"))["items"],
                         [{"project_id": "foreign", "role": "writer"}])
        with self.assertRaises(AccessDenied):
            self.store.list_projects(None)
        for limit, after in [(0, None), (True, None), (101, None), (1, " ")]:
            with self.subTest(limit=limit, after=after), self.assertRaises(ValueError):
                self.store.list_projects(self.writer, limit=limit, after=after)

    def test_context_pages_use_stable_id_order_and_recheck_membership(self):
        created = [self.store.publish(self.writer, "shared", "title", str(i)) for i in range(3)]
        first = self.store.list_latest_page(self.viewer, "shared", limit=1)
        first_id = first["items"][0]["context_id"]
        self.assertEqual(first["next_cursor"], first_id)
        self.store.publish(self.writer, "shared", "changed", "v2", context_id=first_id, expected_version=1)
        second = self.store.list_latest_page(self.viewer, "shared", limit=1, after=first["next_cursor"])
        third = self.store.list_latest_page(self.viewer, "shared", limit=1, after=second["next_cursor"])
        actual = [first_id, second["items"][0]["context_id"], third["items"][0]["context_id"]]
        self.assertEqual(actual, sorted(c["context_id"] for c in created))
        self.assertIsNone(third["next_cursor"])
        self.assertTrue(all("content" not in row for page in (first, second, third) for row in page["items"]))
        self.store.set_membership("tenant-a", "shared", "bob", None)
        with self.assertRaises(AccessDenied):
            self.store.list_latest_page(self.viewer, "shared", after=first_id)


if __name__ == "__main__":
    unittest.main()
