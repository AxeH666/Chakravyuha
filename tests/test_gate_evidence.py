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

    def test_fencing_requires_the_same_live_operation_handle_across_revocation(self):
        credential = {"family": "a", "epoch": 2}
        handle = {"id": "inventory-id", "accessor": "leaf"}
        meta = {"family": "a", "inventory": "inventory-id", "epoch": "2"}
        native = dict(resource_handles_fenced=True, registry_revoked=True, protected_denied=True,
                      vault_lookup_controls=True, native_open_capabilities=0, vault_accessors_checked=1)
        for changes in ({}, {"meta": dict(meta, epoch="1")}, {"meta": dict(meta, family="b")},
                        {"meta": dict(meta, inventory="different")}, {"handle": None},
                        {"before": 403}, {"after": 200}, {"control": 403}, {"leaf": "other"},
                        {"resource_handles_fenced": False}, {"vault_lookup_controls": False},
                        {"vault_accessors_checked": 0}, {"native_open_capabilities": 1}):
            with self.subTest(changes=changes), patch.object(gate_evidence, "_read_handle") as read, \
                    patch.object(gate_evidence, "RevocationVerifier") as factory:
                registry = Mock()
                read.return_value = changes.get("handle", handle)
                verifier = factory.return_value
                controller = verifier.issuers.for_resource.return_value.controller.return_value
                controller.accessor = "control"
                controller.call.side_effect = [
                    (changes.get("before", 200), {"data": {"accessor": changes.get("leaf", "leaf"),
                        "meta": changes.get("meta", meta)}}, {}),
                    (changes.get("after", 400), {}, {}),
                    (changes.get("control", 200), {"data": {"accessor": "control"}}, {})]
                verifier.return_value = {key: changes.get(key, value) for key, value in native.items()}
                _, result = gate_evidence.revoke_observed({}, registry, credential, "customer_a")
                self.assertIs(result["verified"], not changes)
                read.assert_called_once_with(registry, "a", 2, "customer_a")
                registry.revoke.assert_called_once_with(family="a", expected_epoch=2)
                if read.return_value:
                    self.assertEqual([call.args[2]["accessor"] for call in controller.call.call_args_list],
                                     ["leaf", "leaf", "control"])
