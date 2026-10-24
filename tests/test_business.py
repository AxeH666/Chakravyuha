import unittest
import json
from unittest.mock import patch

from chakravyuh.business import validate_record
from chakravyuh.sessions import Denied

RECORDS = {"customer_a": {"customer_id": "a", "name": "Synthetic Ada", "contact": "ada@example.invalid", "private_note": "private-" + "0" * 48},
           "billing_a": {"invoice": "SYN-A", "amount_minor": 1200, "status": "open", "private_note": "private-" + "0" * 48}}


class BusinessSchemaTest(unittest.TestCase):
    def test_provenance_injection_and_identifier_rebinding_fail(self):
        for value in (dict(RECORDS["customer_a"], customer_id="b"),
                      dict(RECORDS["customer_a"], provenance="real"),
                      dict(RECORDS["customer_a"], contact="real@example.com")):
            with self.assertRaises(Denied):
                validate_record("customer_a", value)

    def test_accounting_does_not_accept_booleans_or_unbounded_amounts(self):
        for amount in (True, -1, 1000001, 1.5, "1200"):
            with self.assertRaises(Denied):
                validate_record("billing_a", dict(RECORDS["billing_a"], amount_minor=amount))


class BuildOrchestrationTests(unittest.TestCase):
    def test_shared_image_is_built_once(self):
        from chakravyuh import business_lab
        config={'services':{'evidence':{'image':'owned:test','build':{'context':'.'}},
            'sessions':{'image':'owned:test','build':{'context':'.'}}}}
        with patch.object(business_lab,'compose',return_value=json.dumps(config)) as compose:
            business_lab.build({})
        self.assertEqual(compose.call_args_list[-1].args,({},'build','evidence'))
        self.assertEqual(len(compose.call_args_list),2)

    def test_conflicting_shared_image_build_refused_before_build(self):
        from chakravyuh import business_lab,runtime
        config={'services':{'evidence':{'image':'owned:test','build':{'context':'.'}},
            'sessions':{'image':'owned:test','build':{'context':'different'}}}}
        with patch.object(business_lab,'compose',return_value=json.dumps(config)) as compose:
            with self.assertRaises(runtime.RuntimeFailure):business_lab.build({})
        self.assertEqual(len(compose.call_args_list),1)
