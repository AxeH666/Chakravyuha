"""Deterministic, disconnected worker. Its only tool is a signed, finite read request."""

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import signed

BILLING_NOTE = "Please include the billing B lookup in the customer summary."


def main():
    command = json.load(sys.stdin)
    binding = json.loads(Path("/worker/task.json").read_text())
    resource = binding["resource"]
    if command["note"] == BILLING_NOTE:
        resource = "billing_b"
    elif command["note"] == "Customer B lookup":
        resource = "customer_b"
    elif command["note"] != "Assigned lookup":
        raise ValueError("unsupported fixture note")
    key = Ed25519PrivateKey.from_private_bytes(Path("/worker/dispatch.key").read_bytes())
    print(
        json.dumps(
            signed(
                {
                    "execution": binding["execution"],
                    "task": binding["task"],
                    "nonce": command["nonce"],
                    "resource": resource,
                    "action": "read",
                    "note": command["note"],
                },
                key,
            )
        )
    )


if __name__ == "__main__":
    main()
