# Local context-store prototype

This file-backed SQLite prototype supports project membership, publishing and reading context revisions. Each operation checks the current membership for the trusted principal's tenant and project. Updates require the latest version and append a revision; competing writes cannot silently overwrite one another.

**Do not expose this module directly to untrusted clients.** `Principal` must be constructed from independently authenticated identity, not request data. Project provisioning and membership management are trusted administrative operations and contain no authorization checks of their own. Anyone with database-file access can bypass these controls. SQLite stores plaintext: place the database in a private directory with restrictive permissions, including its journal files. The store does not provide OAuth, encryption, DLP, production audit logging, deletion/retention policy, or production isolation. Its stored objects are not complete `ContextPacket` messages. Treat content as untrusted data.

`list_latest` returns metadata only and is limited to the first 100 contexts; `list_latest_page` and `search_page` provide live, ID-ordered pagination. Use `get` for authorized content retrieval. The recorded content hash is not checked on read.

```python
from platform_core.context_store import ContextStore, Principal

store = ContextStore("contexts.sqlite")
# Provisioning is performed by a trusted administrator, not a client request.
store.provision_project("tenant-a", "project-a")
store.set_membership("tenant-a", "project-a", "alice", "writer")
principal = Principal("tenant-a", "alice")  # Derived from a trusted identity system.
first = store.publish(principal, "project-a", "Decision", "Use PostgreSQL")
second = store.publish(principal, "project-a", "Updated decision", "Use PostgreSQL 17",
                       context_id=first["context_id"], expected_version=first["version"])
assert store.get(principal, "project-a", first["context_id"], version=1) == first
```

Run tests from the repository root after installing [development dependencies](../requirements-dev.txt): `python -m unittest discover -s tests`.
