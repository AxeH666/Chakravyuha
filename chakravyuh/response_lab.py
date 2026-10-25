"""Native verification adapter; caller assertions cannot close revocation."""

import psycopg

from chakravyuh import business_lab, resource_lab


class RevocationVerifier:
    def __init__(self, manifest, registry, credentials):
        self.manifest, self.registry, self.credentials = manifest, registry, credentials
        self.issuers = resource_lab.issuer(manifest)

    def __call__(self, family):
        credential = self.credentials[family]
        with self.registry.connect() as connection:
            state = connection.execute("SELECT state,principal FROM sessions.families WHERE id=%s", (family,)).fetchone()
            operations = connection.execute("SELECT closed_at,resources FROM sessions.operations WHERE family=%s", (family,)).fetchall()
        if not state or state["principal"] not in {"user-a", "user-b", "service-a", "service-b"}:
            raise ValueError("unsupported native verification scope")
        scope = state["principal"][-1]
        with psycopg.connect(**business_lab.db_config(self.manifest)) as connection:
            open_caps = connection.execute("SELECT count(*) FROM business.capabilities WHERE family=%s AND NOT closed", (family,)).fetchone()[0]
        known = bool(operations) and all(row["closed_at"] is not None and row["resources"].get("phase") == "closed" for row in operations)
        controller = self.issuers.scopes[scope].controller()
        def positive():
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": controller.accessor})
            return status == 200 and value.get("data", {}).get("accessor") == controller.accessor
        controls = positive()
        lookups = []
        for row in operations:
            accessor = row["resources"].get("vault_accessor")
            if not accessor:
                known = False
                continue
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": accessor})
            lookups.append(status in (400, 403) and not value.get("data"))
        controls = positive() and controls
        path = "/billing/b" if state["principal"] == "service-b" else "/customers/" + scope
        status, body, _ = business_lab.call(self.manifest, "GET", path,
            identity=state["principal"] if state["principal"].startswith("service-") else "client", token=credential["token"])
        return {"registry_revoked": bool(state and state["state"] == "revoked"),
                "protected_denied": status == 403 and "record" not in body,
                "resource_handles_fenced": known and open_caps == 0 and controls and bool(lookups) and all(lookups),
                "native_open_capabilities": open_caps, "vault_lookup_controls": controls,
                "vault_accessors_checked": len(lookups), "protected_status": status,
                "scope": "registered family, observed database and Vault handles; no runtime-stop claim"}
