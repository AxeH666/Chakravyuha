package chakra_test

import rego.v1

test_finite_grants if {
    data.chakra.allow with input as {"subject": "user-a", "workload": "browser", "resource": "customer_a", "action": "read"}
    not data.chakra.allow with input as {"subject": "user-a", "workload": "browser", "resource": "customer_b", "action": "read"}
    not data.chakra.allow with input as {"subject": "service-a", "workload": "service-b", "resource": "config_a", "action": "read"}
    not data.chakra.allow with input as {"subject": "synthetic-admin", "workload": "browser", "resource": "config_a", "action": "read"}
}

test_unknown_and_privileged_operations if {
    every action in ["write", "export", "decrypt", "terminate", "policy_update"] {
        not data.chakra.allow with input as {"subject": "synthetic-admin", "workload": "browser", "resource": "customer_a", "action": action}
    }
    not data.chakra.allow with input as {}
    not data.chakra.allow with input as {"subject": "drona", "workload": "browser", "resource": "customer_a", "action": "read"}
}

test_management_api_denied if {
    not data.system.authz.allow with input as {"identity": "CN=chakra-authorizer", "method": "PUT", "path": ["v1", "policies", "pwn"], "params": {}}
    not data.system.authz.allow with input as {"identity": "CN=drona", "method": "POST", "path": ["v1", "data", "chakra", "decision"], "params": {}}
    data.system.authz.allow with input as {"identity": "CN=chakra-authorizer", "method": "POST", "path": ["v1", "data", "chakra", "decision"], "params": {}}
}

test_business_mutation_scope if {
    data.chakra.allow with input as {"subject": "user-a", "workload": "browser", "resource": "customer_a", "action": "update"} with data.business_enabled as true
    not data.chakra.allow with input as {"subject": "user-a", "workload": "browser", "resource": "customer_b", "action": "update"} with data.business_enabled as true
    not data.chakra.allow with input as {"subject": "user-a", "workload": "browser", "resource": "customer_a", "action": "delete"} with data.business_enabled as true
    data.chakra.allow with input as {"subject": "synthetic-admin", "workload": "browser", "resource": "billing_b", "action": "delete"} with data.business_enabled as true
    not data.chakra.allow with input as {"subject": "synthetic-admin", "workload": "browser", "resource": "config_a", "action": "delete"} with data.business_enabled as true
    not data.chakra.allow with input as {"subject": "user-a", "workload": "browser", "resource": "customer_a", "action": "update"} with data.business_enabled as false
}
