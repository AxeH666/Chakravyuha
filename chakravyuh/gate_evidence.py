"""Scoped native readbacks for the Rotating Gates demonstration."""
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


def observe_fence(manifest, registry, credential):
    family = credential["family"]
    native = RevocationVerifier(manifest, registry, {family: credential})(family)
    # This case makes protected reads. A non-vacuous proof must include at
    # least one actual Vault handle lookup and its reachable control.
    verified = (native["resource_handles_fenced"] is True
                and native["registry_revoked"] is True and native["protected_denied"] is True
                and native["vault_lookup_controls"] is True
                and native["native_open_capabilities"] == 0
                and native["vault_accessors_checked"] > 0)
    return {"family_alias": digest(family), "verified": verified, "native": native}
