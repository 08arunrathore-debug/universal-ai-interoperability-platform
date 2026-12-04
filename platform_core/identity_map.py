"""Trusted local mapping from authenticated issuer/subject pairs to principals.

This module does not authenticate credentials, validate tokens, or store secrets.
Only an authentication component that has already validated an issuer and subject
may call resolve; never trust raw request fields or tenant claims as identity.
Provision, revoke and restore are trusted administrative operations with no caller
authorization of their own. Direct SQLite access bypasses all controls.

Bindings are exact, case-sensitive strings with no URL or Unicode normalization.
A binding remains reserved after revocation so it cannot be silently reassigned.
The returned Principal is a snapshot: revoking a binding cannot invalidate one
already returned. Resolve on each request, and separately revoke project membership
when immediate resource access revocation is required; racing requests may finish.
"""

from .context_store import ContextStore, Principal, _identifier


class IdentityConflict(Exception):
    """A subject is already bound to another principal or must be restored."""


class IdentityNotMapped(Exception):
    """An identity has no active binding (or an exact binding to restore)."""


class IdentityMap:
    """File-backed local identity bindings, not an identity provider or policy engine."""

    def __init__(self, context_store):
        if not isinstance(context_store, ContextStore):
            raise TypeError("context_store must be a ContextStore")
        self._store = context_store
        with self._store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS identity_bindings (
                issuer TEXT NOT NULL, subject TEXT NOT NULL,
                tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
                active INTEGER NOT NULL CHECK(active IN (0, 1)),
                PRIMARY KEY (issuer, subject)
            )""")

    @staticmethod
    def _identity(issuer, subject):
        _identifier(issuer, "issuer")
        _identifier(subject, "subject")

    @staticmethod
    def _principal(tenant_id, user_id):
        _identifier(tenant_id, "tenant_id")
        _identifier(user_id, "user_id")

    def provision(self, issuer, subject, tenant_id, user_id):
        """Trusted admin: bind an identity once; repeating an active binding is safe.

        This does not grant project membership. A revoked binding cannot be
        re-enabled by repeating provisioning; use the explicit restore operation.
        """
        self._identity(issuer, subject)
        self._principal(tenant_id, user_id)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._active_principal(db,tenant_id,user_id)
            row = db.execute("SELECT tenant_id, user_id, active FROM identity_bindings WHERE issuer=? AND subject=?",
                             (issuer, subject)).fetchone()
            if row is None:
                db.execute("INSERT INTO identity_bindings VALUES (?, ?, ?, ?, 1)",
                           (issuer, subject, tenant_id, user_id))
            elif row["tenant_id"] != tenant_id or row["user_id"] != user_id or not row["active"]:
                raise IdentityConflict("identity already bound or revoked")

    def revoke(self, issuer, subject):
        """Trusted admin: deactivate the binding. Return whether it was active."""
        self._identity(issuer, subject)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute("UPDATE identity_bindings SET active=0 WHERE issuer=? AND subject=? AND active=1",
                                (issuer, subject))
            return result.rowcount == 1

    def restore(self, issuer, subject, tenant_id, user_id):
        """Trusted admin: reactivate only the original binding, never reassign it."""
        self._identity(issuer, subject)
        self._principal(tenant_id, user_id)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._active_principal(db,tenant_id,user_id)
            result = db.execute("""UPDATE identity_bindings SET active=1
                WHERE issuer=? AND subject=? AND tenant_id=? AND user_id=?""",
                (issuer, subject, tenant_id, user_id))
            if result.rowcount != 1:
                raise IdentityNotMapped("identity binding not found")

    def resolve(self, issuer, subject):
        """Resolve independently authenticated claims; never take tenant from a claim."""
        self._identity(issuer, subject)
        with self._store._connect() as db:
            db.execute("BEGIN")
            row = db.execute("""SELECT tenant_id, user_id FROM identity_bindings
                WHERE issuer=? AND subject=? AND active=1""", (issuer, subject)).fetchone()
            if row is None:
                raise IdentityNotMapped("identity not mapped")
            if db.execute('SELECT 1 FROM principal_suspensions WHERE tenant_id=? AND user_id=?',
                          (row['tenant_id'],row['user_id'])).fetchone():
                raise IdentityNotMapped('identity not mapped')
            return Principal(row["tenant_id"], row["user_id"])
