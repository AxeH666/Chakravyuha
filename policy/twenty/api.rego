package system.authz

import rego.v1

default allow := false

allow if {
    input.identity == "CN=chakra-authorizer"
    input.method == "POST"
    input.path == ["v1", "data", "chakra", "decision"]
    count(input.params) == 0
}
