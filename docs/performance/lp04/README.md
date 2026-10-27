# LP-04 isolated credential experiment

> **Status, 27 October 2026:** scope review (PR51) and the integrated reusable
> implementation (PR52, `dd5062d`) are merged. Native proofs, final review and
> bounded limits live in [integration.md](integration.md), which supersedes this
> file's "pending" statements and prototype limits. Integrated caps are 32
> families / 128 handles; the integration worktree was removed after merge. This
> file remains the historical isolated-experiment record.

27 October 2026. Research merged; owner reversed rejection and authorized
pursuing bounded reuse under the [v1.2 amendment](../../../CHAKRAVYUH_Credential_Reuse_Amendment_v1.2.md).
Designated scope and integrated-code review are complete; the reusable path is
merged (PR52), while full v1.0 acceptance remains INCOMPLETE. This directory is
never imported by product runtime. Existing one-use roles,
operation evidence and containment assertions remain unchanged.

## Question and boundary

Measure exact-resource/action service-token reuse against one-use tokens with
the same pinned Vault, audit logging, TLS pool and durable storage. Exercise a
durable family/epoch inventory with the real registry and fresh native OPA.
The experiment runs in an owner-controlled process against three isolated
containers (Vault, PostgreSQL, OPA). It is not an HTTP executor replacement or
an end-to-end performance/security qualification. No application receives a
token. Test-only inspection of memory models selective bearer theft explicitly.

The candidate has a 30-second hard lifetime, no renewal, at most eight families,
32 live slots, one active lifecycle operation and seven waiters. One process
holds an OS file lease; a second local process cannot serve the inventory.
The conservative serialized executor is an experiment constraint, not a
capacity recommendation. Multi-host failover is outside this prototype.
Every operation obtains the current registry guard, asks OPA, commits policy
evidence and holds the guard through the caller's result-consumption scope.
Inventory contains accessors, never bearer tokens or cryptographic keys.

## Crash/revocation table (written before implementation)

| Stop point | Durable state / possible authority | Recovery / externally permitted result |
|---|---|---|
| Before intent | No new grant | No result; ordinary retry is a new authorized request |
| Intent committed, before mint | Family/epoch/resource/action and parent accessor; no known child | Revoke parent and verify absence, accepting collateral availability loss |
| Mint sent, reply lost | Same intent; child may exist | No retry; revoke known parent and descendants, verify native absence |
| Reply received, before accessor commit | Same intent; child exists only in memory | Same parent recovery; token is never eligible yet |
| Accessor committed, before eligibility | Exact accessor is discoverable | Revoke accessor and verify; restart never resumes a saved bearer |
| During Transit or output | Current guard blocks family fence; inventory live | Revocation waits or fails boundedly; never report containment before drain and closure |
| Transit reply lost | Effect unknown; no automatic replay | Deny output, retain authority inventory for explicit recovery |
| Retirement marked, before native revoke | Accessor/parent discoverable; authority may remain | Retry verified revocation during explicit recovery, not application success |
| Native revoke succeeded, before closed commit | Native absent, durable retiring | Repeat lookup/revoke with live positive controls, then commit terminal state |
| Family registry fence committed, before crypto closure | Registry denied; stolen bearer may still work | Report registry-only fence, never complete containment; finish inventory closure |
| Restart / controller loss | No memory bearer; durable inventory survives | Exclusive startup reconciliation closes every old live handle before admission |
| Vault unavailable during recovery | Authority unknown | Keep inventory pending and executor unavailable; TTL is not containment proof |

## Evidence and adoption work

Version `lp04-credential-experiment-v1` describes inventory closure separately
from operation completion. It does not reinterpret historical `vault_closed`.
Before production adoption, integrate and independently test ResourceAccess,
registry renewal/revoke, resource reconciliation, response containment verifier,
broker consumers, backup/recovery and output fencing. Keep native one-use DB
capabilities, receipts, three policy boundaries and durable operation closure.
Those integrations and end-to-end p95 remain NOT TESTED by this component.

Rollback of the experiment: cease admission, close every inventoried authority
with positive controls, verify no open rows, stop only exact owned containers
and preserve the journal/audit evidence. If closure is unknown, retain evidence
and report incomplete closure even if containers have been stopped.

## Running and interpreting this experiment

From a clean committed worktree, using the existing pinned environment:

```sh
/home/axehe/chakravyuha/.venv/bin/python -m unittest discover -s docs/performance/lp04 -p 'test_*.py' -v
/home/axehe/chakravyuha/.venv/bin/python docs/performance/lp04/probe.py --samples 30 --lifetimes 6
/home/axehe/chakravyuha/.venv/bin/python docs/performance/lp04/verify.py PRIVATE_CAPTURE_DIRECTORY --output PRIVATE_SUMMARY_FILE
```

The probe requires the shared native-suite lease and refuses an existing marker
or dirty source. It builds no images and starts only the three pinned native
dependencies. It preserves failures, the complete planned denominator, raw
observations, source revision, same-custody signed plan/capture and exact owned
cleanup. Native records remain private. Publication requires a known-secret
scan, including the retained `known-bearers.private.json` file. Signatures and
artifact hashes detect changes; they do not establish independent custody.

Three alternating paired blocks measure encryption and decryption. Six low-rate
time points, with one encrypt and one decrypt measurement each (12 total),
spaced 31 seconds apart span five complete 30-second lifetimes.
Ten new-family requests include their initial issuance; login is outside the
protected-operation timer. Every returned ciphertext is decrypted with a
separate scoped native verifier after the timed call. Its recorded observer
cost applies to both variants and means these are closed-loop component timings,
not throughput or an uncontended full-product benchmark.

`latency_ms` includes registry, fresh OPA, durable evidence and credential work.
For reuse, `credential_and_transit_ms` includes inventory SQL/retirement as well
as Vault calls; it is deliberately not labelled exclusive Vault time. For
one-use, `vault_lifecycle_ms` includes issuance, Transit and verified closure.
Do not add these nested figures to total latency. Warm, first/refresh and
new-family groups remain distinct. Terminal retirement and lifecycle event
costs are reported separately; they have not disappeared into warmup.

The fault hooks interrupt actual native issuance after the Vault response,
before inventory commit, or after native revocation before terminal commit.
They model these crash boundaries without claiming an actual OS process kill
or a network packet loss. Restart tests discard the manager's token memory and
reconstruct it against the existing journal. Native `pg_blocking_pids` proves
the registry waits in the issuance, pre-Transit and result-consumption scopes;
the pre-Transit hold is not an observation of a blocked Vault RPC in flight.
Actual executor crash/kill and full in-flight RPC races remain integration work.

Two legitimate families are submitted using two caller threads; the prototype
serializes their execution. Success of both proves two-family service, not
overlapping native execution or product concurrency capacity. A separate native
registered-operation marker proves that a nonzero registry drain prevents a
crypto-closure result; it contains no business capability/effect. Actual effect
drain remains an integration requirement. Capacity refusal has its own durable
`lp04-capacity` audit outcome, distinct from the earlier policy decision.

## External mechanism references

Checked 27 October 2026: [Vault token API](https://developer.hashicorp.com/vault/api-docs/auth/token)
defines role restrictions, use limits, TTL and accessor revocation;
[Vault token semantics](https://developer.hashicorp.com/vault/docs/concepts/tokens)
describes service-token parent/child lifecycles. These support the experiment's
mechanism, not equivalence to one-use grants. Native tests on the pinned Vault
decide compatibility. Family metadata is correlation only: a stolen reusable
bearer bypasses registry/OPA and may repeat its exact Transit operation until
revocation/expiry. Network isolation and TTL do not restore one-use semantics.
