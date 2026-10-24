"""Finite synthetic business schema shared by protected and baseline services."""

import json
import re

from chakravyuh.sessions import Denied

SCOPES = {"a": {"customer_a", "customer_b", "config_a"},
          "b": {"billing_a", "billing_b", "config_b"}}
ACTIONS = {"GET": "read", "PUT": "update", "DELETE": "delete"}
FIELDS = {**{name: {"customer_id", "name", "contact", "private_note"} for name in ("customer_a", "customer_b")},
          **{name: {"invoice", "amount_minor", "status", "private_note"} for name in ("billing_a", "billing_b")},
          **{name: {"setting", "private_note"} for name in ("config_a", "config_b")}}


def validate_record(target, value):
    if not isinstance(value, dict) or set(value) != FIELDS[target]:
        raise Denied("invalid business schema")
    if not isinstance(value["private_note"], str) or not re.fullmatch(r"private-[0-9a-f]{48}", value["private_note"]):
        raise Denied("invalid synthetic private note")
    if target.startswith("customer"):
        valid = (value["customer_id"] == target[-1] and isinstance(value["name"], str)
                 and re.fullmatch(r"[A-Za-z ]{1,64}", value["name"])
                 and isinstance(value["contact"], str)
                 and re.fullmatch(r"[a-z]{1,32}@example\.invalid", value["contact"]))
    elif target.startswith("billing"):
        valid = (value["invoice"] == "SYN-" + target[-1].upper()
                 and type(value["amount_minor"]) is int and 0 <= value["amount_minor"] <= 1000000
                 and value["status"] in ("open", "paid", "cancelled"))
    else:
        valid = isinstance(value["setting"], str) and re.fullmatch(r"[a-z0-9-]{1,64}", value["setting"])
    if not valid:
        raise Denied("invalid business values")
    return value


def read_body(handler, target, *, encrypted=False):
    lengths = handler.headers.get_all("Content-Length", [])
    if handler.headers.get("Transfer-Encoding") or len(lengths) > 1:
        raise Denied("ambiguous body")
    if handler.command != "PUT":
        if lengths and lengths != ["0"]:
            raise Denied("unexpected body")
        return None
    if (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0])
            or not 1 <= int(lengths[0]) <= (8192 if encrypted else 2048)
            or handler.headers.get_all("Content-Type", []) != ["application/json"]):
        raise Denied("bounded JSON required")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Denied("duplicate field")
            result[key] = value
        return result
    try:
        value = json.loads(handler.rfile.read(int(lengths[0])), object_pairs_hook=unique)
        if encrypted:
            if (not isinstance(value, dict) or set(value) != {"ciphertext"} or not isinstance(value["ciphertext"], str)
                    or not re.fullmatch(r"vault:v[0-9]+:[A-Za-z0-9+/=]{1,4096}", value["ciphertext"])):
                raise Denied("invalid encrypted payload")
            return value
        return validate_record(target, value)
    except (ValueError, TypeError, RecursionError) as exc:
        raise Denied("invalid JSON") from exc


def baseline_allowed(subject, workload, target, action):
    # Ordinary authentication/business roles remain. Deliberate baseline omissions:
    # no per-user object ownership, no live revocation, no scoped DB row policy.
    expected = subject if subject.startswith("service-") else "browser"
    if workload != expected:
        return False
    if target.startswith("config"):
        return subject == "service-" + target[-1] and action in {"read", "update"}
    if action == "read":
        return True
    if action == "delete":
        return subject == "synthetic-admin"
    if action == "update":
        return (subject == "synthetic-admin" or (subject.startswith("user-") and target.startswith("customer"))
                or (subject == "service-b" and target.startswith("billing")))
    return False
