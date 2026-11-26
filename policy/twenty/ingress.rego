package chakra

import rego.v1

default allow := false

allow if {
    input.action == "read"
    input.resource == data.company
    input.workload == data.workloads[input.subject]
}

decision := {"allow": allow, "revision": data.policy_revision}
