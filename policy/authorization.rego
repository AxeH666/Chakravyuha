package chakra

import rego.v1

default allow := false

# Exact finite grants. Administrative login is not Vault or policy authority.
grants := {
    "user-a": {"customer_a", "billing_a"},
    "user-b": {"customer_b", "billing_b"},
    "service-a": {"customer_a", "customer_b", "config_a"},
    "service-b": {"billing_a", "billing_b", "config_b"},
    "synthetic-admin": {"customer_a", "customer_b", "billing_a", "billing_b"},
}
workloads := {"user-a": "browser", "user-b": "browser", "synthetic-admin": "browser",
              "service-a": "service-a", "service-b": "service-b"}

allow if {
    input.action == "read"
    input.workload == workloads[input.subject]
    input.resource in grants[input.subject]
}

decision := {"allow": allow, "revision": data.policy_revision}

# Mutation grants are enabled only by the operator's business deployment data.
updates := {"user-a": {"customer_a"}, "user-b": {"customer_b"},
            "service-a": {"config_a"}, "service-b": {"billing_a", "billing_b", "config_b"},
            "synthetic-admin": {"customer_a", "customer_b", "billing_a", "billing_b"}}

allow if {
    data.business_enabled == true
    input.action == "update"
    input.workload == workloads[input.subject]
    input.resource in updates[input.subject]
}

allow if {
    data.business_enabled == true
    input.action == "delete"
    input.subject == "synthetic-admin"
    input.workload == "browser"
    input.resource in grants["synthetic-admin"]
}
