"""Scoped native readbacks for the Rotating Gates demonstration."""
from contextlib import closing

from chakravyuh.credential_inventory import PROTOCOL
from chakravyuh.evidence import digest
from chakravyuh.response_lab import RevocationVerifier


def renew_observed(registry, credential):
    with registry.guard(credential["token"]) as before:
        family, epoch, session_id = before["family"], before["epoch"], before["session_id"]
    replacement = registry.renew(credential["token"], credential["csrf"])
    with registry.guard(replacement["token"]) as after:
        new_epoch = after["epoch"]
        matched = (family == after["family"] == replacement["family"] == credential["family"]
                   and session_id == credential["session_id"]
                   and session_id != after["session_id"] == replacement["session_id"]
                   and type(epoch) is int and type(new_epoch) is int
                   and epoch == credential["epoch"] and new_epoch == replacement["epoch"]
                   and new_epoch == epoch + 1)
    return replacement, {"family_alias": digest(family), "initial_epoch": epoch,
                         "renewed_epoch": new_epoch, "verified": matched}


def _read_handle(registry, family, epoch, resource):
    # Match the actual completed protected read to the still-active leaf.
    with registry.connect() as db:
        return db.execute("""
            SELECT h.id, h.accessor FROM sessions.crypto_handles h
            JOIN sessions.operations o ON o.family=h.family AND o.epoch=h.epoch
             AND o.resources->>'credential_handle'=h.id AND o.resources->>'target'=h.resource
            WHERE h.family=%s AND h.epoch=%s AND h.resource=%s AND h.action='decrypt'
              AND h.phase='active' AND h.accessor IS NOT NULL AND o.closed_at IS NOT NULL
              AND o.resources->>'action'='read' AND o.resources->>'phase'='closed'
              AND o.resources->>'credential_protocol'=%s
              AND o.resources->>'credential_state'='inventory_managed'
              AND o.resources->'operation_complete'='true'::jsonb
            ORDER BY o.closed_at DESC, h.id LIMIT 1
        """, (family, epoch, resource, PROTOCOL)).fetchone()


def _lookup(controller, accessor):
    status, value, _ = controller.call("POST", "auth/token/lookup-accessor", {"accessor": accessor})
    return status, value.get("data") or {}


def revoke_observed(manifest, registry, credential, resource):
    family, epoch = credential["family"], credential["epoch"]
    verifier = RevocationVerifier(manifest, registry, {family: credential})
    with closing(verifier.issuers):
        handle = _read_handle(registry, family, epoch, resource)
        controller = verifier.issuers.for_resource(resource).controller()
        live = absent = lookup_control = False
        before = after = None
        if handle:
            before, data = _lookup(controller, handle["accessor"])
            metadata = data.get("meta") or {}
            live = (before == 200 and data.get("accessor") == handle["accessor"]
                    and metadata.get("inventory") == handle["id"]
                    and metadata.get("family") == family and metadata.get("epoch") == str(epoch))
        receipt = registry.revoke(family=family, expected_epoch=epoch)
        if handle:
            after, data = _lookup(controller, handle["accessor"])
            absent = after in (400, 403) and not data
            status, control = _lookup(controller, controller.accessor)
            lookup_control = status == 200 and control.get("accessor") == controller.accessor
        native = verifier(family)
    verified = (live and absent and lookup_control
                and native["resource_handles_fenced"] is True
                and native["registry_revoked"] is True and native["protected_denied"] is True
                and native["vault_lookup_controls"] is True
                and native["native_open_capabilities"] == 0 and native["vault_accessors_checked"] > 0)
    return receipt, {"family_alias": digest(family), "epoch": epoch, "resource": resource,
                     "operation_handle_alias": digest(handle["id"]) if handle else None,
                     "lookup_before": before, "matched_live_leaf": live, "lookup_after": after,
                     "lookup_control_after": lookup_control, "verified": verified, "native": native}
