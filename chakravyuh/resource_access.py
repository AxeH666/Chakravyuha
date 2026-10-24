"""Trusted per-operation credential issuance and native database effect fencing."""

import base64
import json
import secrets

from psycopg_pool import ConnectionPool

from chakravyuh.business import SCOPES
from chakravyuh.runtime import RuntimeFailure
from chakravyuh.sessions import fingerprint


class ResourceAccess:
    def __init__(self, registry, database, issuer):
        self.registry, self.issuer = registry, issuer
        self.pool = ConnectionPool(kwargs=dict(database, connect_timeout=2,
            options="-c statement_timeout=1000 -c lock_timeout=500"),
            min_size=1, max_size=4, timeout=.5, max_waiting=16, open=True)

    def journal(self, operation, value):
        with self.registry.connect() as db:
            updated = db.execute("UPDATE sessions.operations SET resources=%s::jsonb "
                "WHERE id=%s AND instance=%s AND closed_at IS NULL "
                "AND (COALESCE(resources->>'phase','')<>'closed' OR %s='closed')",
                (json.dumps(value), operation, self.registry.instance, value["phase"]))
            if updated.rowcount != 1:
                raise RuntimeFailure("resource operation no longer active")

    def prepare(self, identity, operation, target, action, body):
        scope = next((scope for scope, keys in SCOPES.items() if target in keys), None)
        if scope is None or action not in ("read", "update", "delete"):
            raise RuntimeFailure("invalid resource operation")
        cap = secrets.token_hex(32)
        context = {"target": target, "action": action, "phase": "preparing"}
        self.journal(operation, context)
        # The durable row exists before any downstream credential is minted.
        # Its lock serializes preparation/effects with cancellation; absence of
        # a receipt or a backend assertion never means that lock has drained.
        with self.pool.connection() as db:
            db.execute("INSERT INTO business.capabilities(operation,digest,family,app_role,resource,action,expires_at) "
                "VALUES(%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '30 seconds')",
                (operation, fingerprint(cap), identity["family"], "app_" + scope, target, action))
        token, payload = None, None
        with self.pool.connection() as db:
            row = db.execute("SELECT closed FROM business.capabilities WHERE operation=%s FOR UPDATE", (operation,)).fetchone()
            if row is None or row[0]:
                raise RuntimeFailure("resource preparation fenced")
            if action != "delete":
                def remember_parent(accessor):
                    context.update(parent_accessor=accessor, phase="issuing")
                    self.journal(operation, context)
                auth = self.issuer.issue(target, "decrypt" if action == "read" else "encrypt", operation,
                    before_issue=remember_parent)
                context.update(vault_accessor=auth["accessor"], phase="issued")
                self.journal(operation, context)
                if action == "read":
                    token = auth["client_token"]
                else:
                    encoded = base64.b64encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).decode()
                    ciphertext = self.issuer.client(auth["client_token"]).require("POST", "transit/encrypt/" + target,
                        {"plaintext": encoded})["data"]["ciphertext"]
                    payload = {"ciphertext": ciphertext}
                    self.issuer.revoke(auth["accessor"])
                    context["vault_closed"] = True
                    self.journal(operation, context)
            db.execute("UPDATE business.capabilities SET payload=%s::jsonb WHERE operation=%s",
                (json.dumps(payload) if payload is not None else None, operation))
        context["phase"] = "prepared"
        self.journal(operation, context)
        headers = {"X-Chakra-Data-Capability": cap}
        # Keep the decryption credential inside the trusted executor. The app
        # returns ciphertext; a native receipt digest binds what was really read.
        return headers, payload, token

    def fence(self, operation):
        with self.pool.connection() as db:
            row = db.execute("UPDATE business.capabilities SET closed=true WHERE operation=%s RETURNING used",
                (operation,)).fetchone()
            if row is None:
                raise RuntimeFailure("database capability state unknown")
            receipt = db.execute("SELECT resource,action,status,payload_digest FROM business.receipts WHERE operation=%s",
                (operation,)).fetchone()
            if bool(receipt) != row[0]:
                raise RuntimeFailure("database completion proof contradictory")
        return receipt

    def close(self, operation):
        context = None
        try:
            # The row lock waits for actual preparation/effects, including work
            # hidden behind a forged application response. It is idempotent.
            receipt = self.fence(operation)
        finally:
            # Re-read only after the preparation/effect fence: a previous read
            # could miss the credential journaled while preparation held it.
            with self.registry.connect() as db:
                row = db.execute("SELECT resources FROM sessions.operations WHERE id=%s AND instance=%s",
                    (operation, self.registry.instance)).fetchone()
            if row is None or not row["resources"]:
                raise RuntimeFailure("resource handles unknown")
            context = row["resources"]
            accessor = context.get("vault_accessor") or context.get("parent_accessor")
            if accessor and not context.get("vault_closed"):
                self.issuer.revoke(accessor)
        context["phase"], context["vault_closed"] = "closed", True
        self.journal(operation, context)
        return receipt
