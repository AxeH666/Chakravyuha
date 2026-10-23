# Local runtime foundation

This component is a real TLS transport fixture and an actual Docker enforcement
probe. It does not implement the business API, Vault, Trap Chamber or full Escape
Barrier. No product acceptance gate is marked passed.

Requirements: existing Linux Docker Desktop engine, Compose, Python 3.12+, local
OpenSSL, non-root WSL user. Image builds/downloads use the configured engine. No
host firewall changes, paid calls or global Docker cleanup occur.

```sh
python3 -m chakravyuh.runtime preflight
python3 -m chakravyuh.runtime verify
```

`verify` builds the pinned Python image and creates uniquely named owned resources.
It exercises TLS, inspects running namespace/privilege/resource state, proves
three synthetic sink ports reachable from a positive-control container, then
attempts those same destinations from real network-none containers. It removes
its containers/networks and retains a private report/PKI in ignored `.local/`.
The result is a component result; product acceptance stays NOT TESTED. Individual
failures and cleanup failures make verification fail. Never use a passing
preflight inventory as containment evidence.

To keep only the fixture running for manual inspection:

```sh
python3 -m chakravyuh.runtime bootstrap --project chakravyuh-dev
python3 -m chakravyuh.runtime up --project chakravyuh-dev
curl --cacert .local/chakravyuh-dev/pki/ca.crt --cert .local/chakravyuh-dev/pki/client.crt --key .local/chakravyuh-dev/pki/client.key https://localhost:18443/health
python3 -m chakravyuh.runtime down --project chakravyuh-dev
```

Bootstrap refuses existing state. Leaf certificates expire after two days; use
a fresh unique project for another disposable test. State directories are 0700,
private material 0600; CA keys stay on the operator's WSL filesystem, never in
the image or server mounts. This is local development custody, not independent
storage. The fixture permits only its issued probe identity; later service
identities and resource permissions are separate components. A local user with
the CA key or Docker daemon control is inside this foundation's trust boundary.

The sole listener is loopback-published 18443; a normal bridge supports edge
ingress. No egress isolation is claimed for that listener. An early run using an
internal-only network failed readiness because Desktop reported no actual port
binding. The failure is retained in `evidence/pr02-initial-failure.json`; using a
normal ingress network fixed publication. Protected zones remain separate.

The successful observation is in `evidence/pr02-runtime.json`, with source
digests/image ID, observed cgroup limits, errno-based denies and positive
controls. It is an unsigned component report pending PR 03, not an independent
audit. Three synthetic listeners on ports 5432/8200/18080 stand in for reachable
destinations; they are explicitly not implemented DB/Vault services. Later PRs
must repeat actual service, DNS, IPv6, host-gateway and unrelated-network boundary
probes against controlled destinations. No unrelated application is attacked.

Docker's official [none network documentation](https://docs.docker.com/engine/network/drivers/none/)
defines its loopback-only namespace. The [Compose service reference](https://docs.docker.com/reference/compose-file/services/)
documents the limits, bind mounts and privilege options; actual observations are
still required. The [default seccomp profile](https://docs.docker.com/engine/security/seccomp/)
is used, and its active process filter is observed; this does not establish every
future syscall-denial requirement. No AppArmor enforcement is claimed here.

A second retained failure (`evidence/pr02-missing-bind-failure.json`) showed that
Desktop materializes a missing bind source as a directory even with the raw
`--mount` syntax. Startup therefore checks required regular files and private-key
permissions locally before Compose; the real negative test removes the key and
requires refusal with no started container. The server also loads certificates
before opening its listener. No default or plaintext fallback exists.

Standard Linux, independent evidence storage and complete product gates remain
tracked in `../Future Work.md`.
