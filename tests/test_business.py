import unittest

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
