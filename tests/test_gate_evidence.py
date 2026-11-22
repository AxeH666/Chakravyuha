import unittest
from contextlib import nullcontext
from unittest.mock import Mock, patch
from chakravyuh import gate_evidence


class GateEvidenceTests(unittest.TestCase):
    def test_epoch_is_read_from_native_guard(self):
        old = dict(token="old", csrf="fixture", family="a", session_id="first", epoch=7)
        new = dict(old, token="new", session_id="second", epoch=8)
        for observed, valid in ((new, True), (dict(new, epoch=7), False),
                                (dict(new, family="b"), False), (dict(new, session_id="first"), False)):
            registry = Mock()
            registry.renew.return_value = new
            registry.guard.side_effect = [nullcontext(old), nullcontext(observed)]
            _, evidence = gate_evidence.renew_observed(registry, old)
            self.assertIs(evidence["verified"], valid)
            self.assertEqual(evidence["renewed_epoch"], observed["epoch"])

    def test_protected_denial_needs_native_handles_and_controls(self):
        good = dict(resource_handles_fenced=True, registry_revoked=True, protected_denied=True,
                    vault_lookup_controls=True, native_open_capabilities=0, vault_accessors_checked=1)
        for changes in ({}, {"resource_handles_fenced": False}, {"vault_lookup_controls": False},
                        {"native_open_capabilities": 1}, {"vault_accessors_checked": 0}):
            with patch.object(gate_evidence, "RevocationVerifier") as verifier:
                verifier.return_value.return_value = dict(good, **changes)
                result = gate_evidence.observe_fence({}, Mock(), {"family": "a"})
                self.assertIs(result["verified"], not changes)
