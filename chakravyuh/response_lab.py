"""Native verification adapter; caller assertions cannot close revocation."""

import hashlib
import json
import psycopg
from chakravyuh.response_broker import POLICY

from chakravyuh import business_lab, resource_lab
from chakravyuh.business import SCOPES
from chakravyuh.sessions import IDENTITIES
from chakravyuh.credential_inventory import PROTOCOL, MAX_HISTORY
from chakravyuh.evidence import canonical


class RevocationVerifier:
    def __init__(self, manifest, registry, credentials):
        self.manifest, self.registry, self.credentials = manifest, registry, credentials
        self.issuers = resource_lab.issuer(manifest)

    def __call__(self, family):
        credential = self.credentials[family]
        with self.registry.connect() as connection:
            state = connection.execute("SELECT state,principal FROM sessions.families WHERE id=%s", (family,)).fetchone()
            operations = connection.execute("SELECT epoch,closed_at,resources FROM sessions.operations WHERE family=%s", (family,)).fetchall()
            inventory = []
            archive_ok = True
            if self.manifest.get('credential_protocol'):
                if self.manifest['credential_protocol'] != PROTOCOL:
                    raise ValueError('unsupported native credential protocol')
                inventory = connection.execute('SELECT * FROM sessions.crypto_handles WHERE family=%s ORDER BY created_at,id LIMIT %s',
                                               (family, MAX_HISTORY+1)).fetchall()
                if len(inventory) > MAX_HISTORY:
                    raise ValueError('inventory verification bound exceeded')
                # Only handles absent from the hot inventory need the archive:
                # a closed handle still present in the hot table is already
                # covered by the inventory loop. Querying for every handle
                # would falsely require archive rows before reclamation has
                # ever run. A missing/corrupt archive record stays unknown.
                wanted = {row['resources'].get('credential_handle') for row in operations
                          if row['resources'].get('credential_handle')}
                missing = wanted - {row['id'] for row in inventory}
                if missing:
                    try:
                        stored = connection.execute('SELECT record,digest FROM sessions.crypto_archive WHERE id=ANY(%s)',
                                                    (list(missing),)).fetchall()
                    except psycopg.errors.UndefinedTable:
                        stored = []
                    found = set()
                    for item in stored:
                        record = item['record']
                        if (record.get('id') in missing and record.get('phase') == 'closed'
                                and record.get('closed_at')
                                and hashlib.sha256(canonical(record)).hexdigest() == item['digest']):
                            inventory.append(record); found.add(record['id'])
                        else:
                            archive_ok = False
                    if found != missing:
                        archive_ok = False
        if not state or state["principal"] not in IDENTITIES or credential['principal'] != state['principal']:
            raise ValueError("unsupported native verification scope")
        with psycopg.connect(**business_lab.db_config(self.manifest)) as connection:
            open_caps = connection.execute("SELECT count(*) FROM business.capabilities WHERE family=%s AND NOT closed", (family,)).fetchone()[0]
        known = (bool(operations) and archive_ok
                 and all(row["closed_at"] is not None and row["resources"].get("phase") == "closed" for row in operations))
        # Issuer scopes follow resources, not the final letter of a principal.
        # An administrative family can hold operations from both services.
        scopes = {next((scope for scope, resources in SCOPES.items()
                        if row['resources'].get('target') in resources), None) for row in operations}
        if None in scopes:
            known = False
            scopes.remove(None)
        controllers = {scope: self.issuers.scopes[scope].controller() for scope in sorted(scopes)}
        def positive(controller):
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": controller.accessor})
            return status == 200 and value.get("data", {}).get("accessor") == controller.accessor
        controls = bool(controllers) and all([positive(controller) for controller in controllers.values()])
        lookups = []
        handles = []
        for row in operations:
            context = row['resources']
            protocol = context.get('credential_protocol')
            if protocol == PROTOCOL:
                if (context.get('operation_complete') is not True
                        or context.get('credential_state') != 'inventory_managed'
                        or any(k in context for k in ('vault_closed','vault_accessor','parent_accessor'))):
                    known = False
                handle = context.get('credential_handle')
                if handle and not any(item['id'] == handle and item['epoch'] == row['epoch'] and item['resource'] == context.get('target')
                                      and item['action'] == ('decrypt' if context.get('action') == 'read' else 'encrypt')
                                      for item in inventory):
                    known = False
            elif protocol is None:
                accessor = context.get('vault_accessor') or context.get('parent_accessor')
                if accessor:
                    handles.append((accessor,context.get('target')))
                elif context.get('action') != 'delete':
                    known = False
            else:
                known = False
        for row in inventory:
            if row['phase'] != 'closed' or not row['closed_at']:
                known = False
            handles.append((row['accessor'] or row['parent'],row['resource']))
        for accessor, target in handles:
            scope = next((scope for scope, resources in SCOPES.items() if target in resources), None)
            if not accessor or scope not in controllers:
                known = False
                continue
            controller = controllers[scope]
            status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor":accessor})
            lookups.append(status in (400,403) and not value.get('data'))
        controls = all([positive(controller) for controller in controllers.values()]) and controls
        path = ("/billing/b" if state["principal"] == "service-b" else
                "/customers/a" if state["principal"] == "synthetic-admin" else "/customers/" + state['principal'][-1])
        status, body, _ = business_lab.call(self.manifest, "GET", path,
            identity=state["principal"] if state["principal"].startswith("service-") else "client", token=credential["token"])
        return {"registry_revoked": bool(state and state["state"] == "revoked"),
                "protected_denied": status == 403 and "record" not in body,
                "resource_handles_fenced": known and open_caps == 0 and controls
                    and (bool(lookups) or (self.manifest.get('credential_protocol') == PROTOCOL and not inventory))
                    and all(lookups),
                "native_open_capabilities": open_caps, "vault_lookup_controls": controls,
                "credential_protocol": self.manifest.get("credential_protocol", "one-use"),
                "inventory_rows_checked": len(inventory), "vault_accessors_checked": len(lookups), "vault_scopes_checked": sorted(controllers), "protected_status": status,
                "scope": "registered family, observed database and Vault handles; no runtime-stop claim"}


def denial_trigger(service, broker, credential):
    """Owner fixture performs actual forbidden requests; never fabricates evidence."""
    foreign={"user-a":"b","user-b":"a"}.get(credential["principal"])
    if foreign is None:raise ValueError("automatic denial fixture requires a user scope")
    observations=[];evidence_id=None
    for _ in range(POLICY["automatic_denials_required"]):
        status,reply=service.treasury.request(credential["token"],"GET","/treasury/customers/"+foreign)
        if status!=403:raise ValueError("native cross-scope denial trigger failed")
        envelope=service.treasury.events.latest();event=envelope["value"]["decision"]
        if event.get("correlation")!=reply.get("correlation") or event.get("family")!=credential["family"]:
            raise ValueError("native denial event identity mismatch")
        evidence_id=broker.ingest(envelope)
        observations.append({"status":status,"correlation":reply["correlation"],
            "authorization_correlation":event["authorization_correlation"],"evidence_id":evidence_id})
    return evidence_id,observations
