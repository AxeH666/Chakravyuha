package system.authz

import rego.v1

default allow := false

allow if {
    input.identity in {"CN=chakra-authorizer", "CN=chakra-fixture", "CN=business-a", "CN=business-b"}
    input.method == "POST"
    input.path == ["v1", "data", "chakra", "decision"]
    count(input.params) == 0
}
