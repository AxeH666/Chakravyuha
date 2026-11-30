package chakra

import rego.v1

default permitted := false

permitted if {
    data.fixture_roles.allow
    task := data.tasks[input.subject]
    task.role == input.workload
    task.resource == input.resource
    task.action == input.action
    time.now_ns() < task.expires_ns
}

decision := {"allow": permitted, "revision": data.policy_revision}
