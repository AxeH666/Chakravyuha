package chakra

import rego.v1

default allow := false

allow if {
    input.action == "read"
    input.workload == data.workloads[input.subject]
    task := data.tasks[input.subject]
    input.resource == task.company
    time.now_ns() < task.expires_ns
}

decision := {"allow": allow, "revision": data.policy_revision}
