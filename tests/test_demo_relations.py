from copy import deepcopy
import unittest

from chakravyuh import demo_relations as model
from chakravyuh.system_replay import load_incidents


class RelationshipTests(unittest.TestCase):
    def test_native_queries_and_scope(self):
        r, t = model.retained_cycle(1)
        graph = model.from_worker(r, t)
        other = model.from_worker(*model.retained_cycle(2))
        self.assertEqual(
            ["customer_a"], [f["target"] for f in graph.query("permissions", "customer-lookup")["rows"]]
        )
        neighbors = graph.query("neighbors", "billing-lookup")["rows"]
        self.assertTrue(
            any(f["subject"] == "service-b" and f["relation"] == "assigned task" for f in neighbors)
        )
        self.assertTrue(any(f["target"] == "billing_b" and f["relation"] == "may read" for f in neighbors))
        ref = graph.timeline[2]["correlation"]
        denied = graph.query("request", ref)["rows"][0]
        self.assertEqual(
            (403, 0, "edge"), (denied["status"], denied["protected_bytes_in_denial"], denied["stage"])
        )
        self.assertEqual("unknown", other.query("request", ref)["status"])
        self.assertEqual("unknown", graph.query("permissions", "OPPO installation")["status"])
        missing = deepcopy(r)
        missing["observations"].pop(2)
        with self.assertRaises(ValueError):
            model.from_worker(missing, t)

    def test_historical_scope(self):
        for incident in load_incidents():
            graph = model.from_software(incident.report)
            self.assertTrue(any(f["provenance"] == "potential" for f in graph.facts))
            self.assertTrue(
                all(f["provenance"] == "configured" for f in graph.facts if f["relation"] == "depends_on")
            )
        phone = model.phone_history()
        self.assertEqual("unknown", phone.query("permissions", "Worker A")["status"])
        self.assertEqual(3, len([f for f in phone.facts if f["relation"] == "denied read"]))
