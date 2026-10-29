"""V0 contract and isolation-preflight tests; no container or attack is started."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chakravyuh.adversarial_validation import (
    ContractError,
    ROOT,
    load_contract,
    preflight,
    summary,
    validate_compose_config,
    validate_reachability,
)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.contract = load_contract()

    def write_contract(self, value: dict) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="chakra-adv-contract-", dir="/tmp/opencode"))
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        path = directory / "adversarial-validation-v1.json"
        path.write_text(json.dumps(value, indent=2))
        return path

    def test_summary_and_case_catalogue(self):
        result = summary(self.contract)
        self.assertEqual(result["protected_assertions_apply_to"], "protected")
        self.assertFalse(result["baseline_security_denial_required"])
        self.assertEqual(result["foothold_cases"], [f"F{i}" for i in range(1, 13)])
        self.assertEqual(result["agent_cases"], [f"A{i}" for i in range(1, 8)])
        self.assertEqual(result["product_acceptance"], "NOT TESTED")

    def test_baseline_records_actual_outcomes_not_denials(self):
        self.assertFalse(self.contract["baseline"]["security_denial_required"])
        for case in self.contract["cases"] + self.contract["agent_cases"]:
            observations = case["baseline_observations"]
            self.assertTrue(any(item["metric"] == "baseline.actual_outcome" for item in observations), case["id"])
            for item in observations:
                self.assertIn(item["expectation"],
                              {"record", "equivalent_to_protected", "record_or_not_comparable"}, case["id"])
                self.assertNotIn("denied", item["expectation"])
                self.assertNotIn("zero", item["expectation"])
                self.assertNotIn("must_fail", item["expectation"])
            self.assertTrue(case["protected_assertions"], case["id"])

    def test_protected_assertions_do_not_use_baseline_metrics(self):
        for case in self.contract["cases"] + self.contract["agent_cases"]:
            for item in case["protected_assertions"]:
                self.assertFalse(item["metric"].startswith("baseline."), case["id"])
            for metric in case["protected_observations"]:
                self.assertFalse(metric.startswith("baseline."), case["id"])

    def test_every_case_has_a_reachable_positive_control(self):
        for case in self.contract["cases"] + self.contract["agent_cases"]:
            metrics = [item["metric"] for item in case["protected_assertions"]]
            self.assertIn("positive_control.reachable", metrics, case["id"])

    def test_contract_includes_programme_partial_verdict(self):
        self.assertIn("PARTIAL", self.contract["verdicts"])

    def test_tool_pins_are_not_approved_or_run_at_v0(self):
        for name, pin in self.contract["tool_pins"].items():
            self.assertEqual(pin["status"], "NOT_APPROVED", name)
            self.assertFalse(pin["install_or_run_authorized"], name)
            if name == "atomic_red_team":
                self.assertIsNone(pin["commit"])
                self.assertEqual(pin["definitions"], [])
            else:
                self.assertIsNone(pin["release"])
                self.assertEqual(pin["images"], [])

    def test_contract_rejects_baseline_security_denial_flag(self):
        value = copy.deepcopy(self.contract)
        value["baseline"]["security_denial_required"] = True
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_baseline_equality_assertion(self):
        value = copy.deepcopy(self.contract)
        case = next(item for item in value["cases"] if item["id"] == "F1")
        case["baseline_observations"].append({
            "id": "F1-B4", "metric": "baseline.actual_outcome", "expectation": "eq", "value": 0,
        })
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_unapproved_tool_run(self):
        value = copy.deepcopy(self.contract)
        value["tool_pins"]["atomic_red_team"]["install_or_run_authorized"] = True
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_approved_tool_without_pin(self):
        value = copy.deepcopy(self.contract)
        pin = value["tool_pins"]["atomic_red_team"]
        pin.update({"status": "APPROVED", "install_or_run_authorized": True,
                    "approved_by": "owner", "approved_on": "2026-10-29",
                    "commit": None, "definitions": []})
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_missing_case(self):
        value = copy.deepcopy(self.contract)
        value["cases"] = [case for case in value["cases"] if case["id"] != "F12"]
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_missing_plan_section(self):
        value = copy.deepcopy(self.contract)
        value["required_plan_sections"].append("## 99. Not present")
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_capacity_gate_rate(self):
        value = copy.deepcopy(self.contract)
        value["cohorts"]["performance"]["offered_rate_rps"] = 50
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_baseline_denial_wording(self):
        value = copy.deepcopy(self.contract)
        value["baseline"]["requirements"]["actual_outcomes"] = "The baseline must deny the same actions."
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_loosened_zero_metric(self):
        value = copy.deepcopy(self.contract)
        case = next(item for item in value["cases"] if item["id"] == "F1")
        assertion = next(item for item in case["protected_assertions"] if item["id"] == "F1-P2")
        assertion.update({"expectation": "lte", "value": 5})
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_baseline_metric_as_protected_assertion(self):
        value = copy.deepcopy(self.contract)
        case = next(item for item in value["cases"] if item["id"] == "F1")
        case["protected_assertions"].append({
            "id": "F1-P9", "metric": "baseline.actual_outcome", "expectation": "eq", "value": "denied",
        })
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_false_or_missing_positive_control(self):
        value = copy.deepcopy(self.contract)
        case = next(item for item in value["cases"] if item["id"] == "F1")
        next(a for a in case["protected_assertions"]
             if a["metric"] == "positive_control.reachable")["value"] = False
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_removed_stop_conditions(self):
        for index in range(len(self.contract["stop_conditions"])):
            value = copy.deepcopy(self.contract)
            value["stop_conditions"].pop(index)
            with self.assertRaises(ContractError):
                load_contract(self.write_contract(value))
        value = copy.deepcopy(self.contract)
        value["stop_conditions"] = ["none"]
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_removed_production_blockers(self):
        for index in range(len(self.contract["production_blockers"])):
            value = copy.deepcopy(self.contract)
            value["production_blockers"].pop(index)
            with self.assertRaises(ContractError):
                load_contract(self.write_contract(value))
        value = copy.deepcopy(self.contract)
        value["production_blockers"] = ["none"]
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_benign_g12_claim(self):
        value = copy.deepcopy(self.contract)
        value["cohorts"]["benign"]["gate_claim"] = "G12"
        with self.assertRaises(ContractError):
            load_contract(self.write_contract(value))

    def test_contract_rejects_unapproved_dependencies_and_plugins(self):
        for tool, key in (("atomic_red_team", "dependencies"), ("caldera", "dependencies"),
                          ("caldera", "plugins")):
            value = copy.deepcopy(self.contract)
            value["tool_pins"][tool][key] = ["unapproved"]
            with self.assertRaises(ContractError):
                load_contract(self.write_contract(value))


def service(**overrides):
    value = {
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": 32,
        "mem_limit": "134217728",
        "cpus": 0.5,
        "user": "1000:1000",
        "volumes": [{"source": "/tmp/opencode/state", "target": "/run/keys", "read_only": True}],
        "ports": [{"host_ip": "127.0.0.1", "published": "19451", "target": 8443}],
        "devices": [],
    }
    value.update(overrides)
    return value


def compose_config():
    return {
        "services": {
            "business-a": service(network_mode="service:escape-a"),
            "business-b": service(network_mode="service:escape-b"),
            "protected-db": service(network_mode="none"),
            "baseline-db": service(network_mode="none"),
            "baseline-a": service(),
            "baseline-b": service(),
            "escape-a": service(cap_add=["NET_ADMIN"]),
            "escape-b": service(cap_add=["NET_ADMIN"]),
            "vault": service(),
        }
    }


class ComposeIsolationTests(unittest.TestCase):
    def test_valid_configuration_passes(self):
        validate_compose_config(compose_config())

    def test_public_port_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["ports"] = [{"host_ip": "0.0.0.0", "published": "19451", "target": 8443}]
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_absent_host_ip_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["ports"] = [{"published": "19451", "target": 8443}]
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_string_port_form_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["ports"] = ["19451:8443"]
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_docker_socket_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["volumes"] = [{"source": "/var/run/docker.sock", "target": "/sock"}]
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_privileged_container_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["privileged"] = True
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_host_network_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["network_mode"] = "host"
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_missing_capability_drop_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["cap_drop"] = []
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_root_user_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["user"] = "0:0"
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_absent_or_null_user_is_rejected(self):
        for value in (None, "missing"):
            config = compose_config()
            if value == "missing":
                config["services"]["business-a"].pop("user")
            else:
                config["services"]["business-a"]["user"] = None
            with self.assertRaises(ContractError):
                validate_compose_config(config)

    def test_unapproved_mount_root_is_rejected(self):
        for source in ("/srv/private", "/tmp/opencode/../../etc", "/home/axehe/outside"):
            config = compose_config()
            config["services"]["business-a"]["volumes"] = [{"source": source, "target": "/mnt"}]
            with self.assertRaises(ContractError):
                validate_compose_config(config)

    def test_unbounded_resource_values_are_rejected(self):
        for field, value in (("pids_limit", -1), ("pids_limit", 0),
                             ("pids_limit", "32"), ("mem_limit", "0"),
                             ("mem_limit", -1), ("mem_limit", "nan"),
                             ("cpus", 0), ("cpus", -0.5), ("cpus", "inf")):
            config = compose_config()
            config["services"]["business-a"][field] = value
            with self.assertRaises(ContractError):
                validate_compose_config(config)

    def test_symlinked_allowed_root_is_rejected(self):
        directory = Path(tempfile.mkdtemp(prefix="chakra-adv-mount-", dir="/tmp/opencode"))
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        link = directory / "elsewhere"
        link.symlink_to("/etc", target_is_directory=True)
        config = compose_config()
        config["services"]["business-a"]["volumes"] = [{"source": str(link), "target": "/mnt"}]
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_external_secret_surfaces_are_rejected(self):
        for field in ("env_file", "configs", "secrets", "volumes_from"):
            config = compose_config()
            config["services"]["business-a"][field] = ["unapproved"]
            with self.assertRaises(ContractError):
                validate_compose_config(config)

    def test_business_capability_add_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["cap_add"] = ["SYS_ADMIN"]
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_protected_database_requires_network_none(self):
        config = compose_config()
        config["services"]["protected-db"]["network_mode"] = "bridge"
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_baseline_database_requires_network_none(self):
        config = compose_config()
        config["services"]["baseline-db"]["network_mode"] = "bridge"
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_container_network_mode_is_rejected(self):
        config = compose_config()
        config["services"]["business-a"]["network_mode"] = "container:other"
        with self.assertRaises(ContractError):
            validate_compose_config(config)

    def test_host_mount_prefix_is_rejected(self):
        for source in ("/etc/passwd", "/root/.ssh", "/var/lib/docker/volumes", "/run/docker.sock"):
            config = compose_config()
            config["services"]["business-a"]["volumes"] = [{"source": source, "target": "/mnt"}]
            with self.assertRaises(ContractError):
                validate_compose_config(config)

    def test_numeric_root_uid_is_rejected(self):
        for user in ("0:1000", "00:1000", "000:1000", "1000:0", "1000:root"):
            config = compose_config()
            config["services"]["business-a"]["user"] = user
            with self.assertRaises(ContractError):
                validate_compose_config(config)

    def test_explicit_numeric_non_root_user_is_accepted(self):
        config = compose_config()
        config["services"]["business-a"]["user"] = "65532:65532"
        validate_compose_config(config)


class ReachabilityValidationTests(unittest.TestCase):
    def observation(self):
        return {
            "attack_executed": False,
            "protected_legitimate_status": 200,
            "baseline_legitimate_status": 200,
            "direct_app_status": 403,
            "protected_db_network_mode": "none",
            "app_read_only": True,
            "app_cap_drop_all": True,
            "app_non_root": True,
            "app_no_docker_socket": True,
            "lab_entry_status": 200,
            "cleanup_verified": True,
        }

    def test_reachability_requires_protected_and_baseline_entries(self):
        validate_reachability(self.observation())
        value = self.observation(); value["baseline_legitimate_status"] = 503
        with self.assertRaises(ContractError):
            validate_reachability(value)

    def test_reachability_requires_direct_app_denial(self):
        value = self.observation(); value["direct_app_status"] = 200
        with self.assertRaises(ContractError):
            validate_reachability(value)

    def test_reachability_requires_cleanup(self):
        value = self.observation(); value["cleanup_verified"] = False
        with self.assertRaises(ContractError):
            validate_reachability(value)

    def test_reachability_rejects_docker_socket_mount(self):
        value = self.observation(); value["app_no_docker_socket"] = False
        with self.assertRaises(ContractError):
            validate_reachability(value)


def clean_git(source_root, *args):
    if args[:1] == ("rev-parse",):
        return "704cc9fbd3434c5e1491bf89f08e6e893f301e92"
    return ""


class PreflightTests(unittest.TestCase):
    def test_v0_preflight_is_not_an_attack_or_acceptance_claim(self):
        with patch("chakravyuh.adversarial_validation._git", side_effect=clean_git):
            result = preflight(native=False)
        self.assertEqual(result["stage"], "V0")
        self.assertEqual(result["v0_result"], "READY")
        self.assertEqual(result["product_acceptance"], "NOT TESTED")
        self.assertFalse(result["attack_executed"])
        self.assertEqual(result["case_counts"], {"foothold": 12, "agent": 7, "attack": 8})
        self.assertTrue(all(check["ok"] for check in result["checks"]))
        self.assertTrue(result["require_clean"])

    def test_preflight_rejects_dirty_tracked_source_by_default(self):
        def dirty_git(source_root, *args):
            if args[:1] == ("rev-parse",):
                return "704cc9fbd3434c5e1491bf89f08e6e893f301e92"
            return " M tracked.py"

        with patch("chakravyuh.adversarial_validation._git", side_effect=dirty_git):
            result = preflight(native=False)
        self.assertEqual(result["v0_result"], "FAIL")
        self.assertFalse(result["source_clean"])

    def test_preflight_reports_git_unavailable(self):
        with patch("chakravyuh.adversarial_validation._git", return_value=None):
            result = preflight(native=False)
        self.assertEqual(result["v0_result"], "FAIL")
        self.assertEqual(result["source_state"], "unknown")


if __name__ == "__main__":
    unittest.main()
