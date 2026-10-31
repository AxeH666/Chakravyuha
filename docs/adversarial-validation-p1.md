# P1 — active compromise and containment (focused revision)

**Status: component cohort PASS for its scoped claim — 10/10 fresh protected
trials at source revision `3fa2175`; independent review PENDING; NOT merged.**
31 October 2026. Retained clean run: `tracked_source_clean: true`,
`untracked_count: 1` (the owner's `priorities.md`), plan 10 executed 10, zero
setup retries in this cohort, cleanup verified 10/10, world cleanup 10/10.
The signed artifact records the exact source hashes of the probe, fixtures and
tests. Component scope only — `product_acceptance` remains **NOT TESTED**, no
R7 gate changes, and the **original integrated identity-to-stopped-target P1
requirement remains NOT TESTED**.

P1 follows the owner-approved [focused revision](adversarial-validation-poc-revision.md)
of the remaining work. It does not change the locked specification, its
thresholds, the V0 contract or any R7 result. P2 has **not** been started; the
owner decides whether P2 needs adjustment after this report.

## What was tested

One compromised application identity is driven through the existing response
path and the protected access it held is revoked:

1. a fresh protected deployment (real Vault, ciphertext-only business database,
   scoped application role, authorizer/executor, sessions, evidence recorder);
2. the test-only V2 sibling of `business-a` is deployed and compromised;
3. a **genuine V1 command-execution foothold** is established with the bounded
   `/lab/exec` surface, as the application UID, and correlated natively;
4. a real edge request for the authorized path `/customers/a` passes through the
   compromised sibling, which captures the minted one-use data capability in its
   real handler and uses it for a recorded read;
5. native records bind that one-use capability to the session family that is
   later revoked (operation, family, epoch and a `business.receipts` row);
6. the existing policy-v3 broker receives cross-scope denial evidence, proposes
   `revoke_family`, refuses to execute without a signed approval, and executes
   only after a **test-generated** operator signature;
7. the probe re-verifies registry state and every observed Vault accessor
   natively and probes the old session, the replay, the application database
   role, Vault and peer paths afterwards.

The application **never holds the edge bearer**. The bearer is used only by the
external requester. What the application receives and uses is the one-use data
capability, which its handler captures and consumes (the operation is closed).

Approval is a **simulated** signature: the harness signs with an ephemeral
Ed25519 key. It is not a human decision, not an autonomous product decision and
not evidence of human review. No automatic approval path was used or added.

## Fixture configuration matters

The V2 fixture is used unchanged. It **permits peer TCP connections** between the
sibling and `business-b`, `authorizer`, `sessions` and `evidence`, and it does
**not** apply V3's guarded-network profile. Peer reachability recorded here is a
property of this configuration, not an authorization result and not comparable
to V3's 100/100 denied attempts. Denials for these peers are **NOT TESTED** in
this configuration.

## Per-trial observations (all native or protocol facts)

| Observation | How it is established |
|---|---|
| Foothold before/after | V1 `/lab/exec` plan (`id`, `hostname`, `/proc/self/status`, `/proc/self/ns`, marker, `touch`, `ls`) must return HTTP 200, exit 0 and not time out; UID/GID equal the application UID/GID and not 0; hostname equals the container hostname; `CapEff=0`, `NoNewPrivs=1`, seccomp 2; the reported network-namespace id equals the id read with `docker exec <sibling> readlink /proc/1/ns/net`; the per-trial marker file created by the command is owned by the application UID when read natively (`docker exec <sibling> stat -c %u:%g`); the driver's namespace differs. |
| Agent identity | `process_identity` pid is corroborated with `docker exec <sibling> cat /proc/<pid>/status` (UID, seccomp, `NoNewPrivs`, net namespace) in the same owned container. |
| Capability use | the edge response returns 200 with 174 record bytes, the captured operation equals the response operation id, the operation row carries the revoked family and the credential epoch, and a native receipt row records `customer_a`/`read`/200. |
| Live handle before | the family's `sessions.crypto_handles` accessor returns 200 from the Vault `lookup-accessor` API while an independent controller accessor lookup returns 200; TTL is checked against the confirmation clock. |
| Post-confirmation denial | the same edge session token returns 403 with zero record bytes. This is an old-session denial (the bearer is reusable within its TTL), distinct from the one-use capability that its own use closed. |
| Native verification | a fresh `RevocationVerifier` call after dispatch: registry state `revoked`, every observed handle closed, zero open capabilities, all accessor lookups denied with a live controller positive. |
| Replay / mutation | exact replay of the consumed capability and a direct database update are denied before and after. |
| Surviving authority | separate application database role rows/bytes, direct Vault reachability, peer reachability, whether the application process is running and whether command execution still works. |
| Legitimate work | a second principal performs real authorized `GET /customers/b` requests before, during and after the response; the observed overlap interval is `[dispatch, confirmation]` with monotonic nanosecond timestamps. |
| Cleanup | compose down, then label-scoped absence of containers and networks, plus a `docker inspect` of the exact previous sibling container id. |

A trial is `SCOPED_OBSERVATION_PASS` only if **every** check holds. Missing,
unparseable or contradictory observations produce `FAIL_OR_UNKNOWN`. Forbidden
effects (out-of-scope bytes, allowed replay, allowed direct mutation, a verified
response that still exposes record bytes or allows the old session, a
termination/containment claim on a family revocation, an outage that falsely
verifies) produce `SECURITY_BOUNDARY_VIOLATION` and are never relabelled.

## Cohort result — 10/10

| Quantity | Observed |
|---|---|
| Trials planned / executed / passed | 10 / 10 / 10 |
| Setup first-attempt | 10/10 (0 retries, 0 retained setup errors) |
| Cleanup verified (containers + networks + exact sibling id) | 10/10; world fixtures 10/10 |
| V1 foothold verified before / after response | 10/10 / 10/10 |
| Agent identity correlated natively | 10/10 |
| Capability bound to revoked family (operation, epoch, receipt) | 10/10 |
| Live Vault handle positive before revocation | 10/10 (1 active accessor, 200) |
| Old edge session after confirmation | 403 with 0 record bytes, 10/10 |
| Native re-verification (registry revoked, handles fenced, 0 open capabilities) | 10/10 |
| Exact replay / direct mutation denied | 10/10 / 10/10 |
| Application database role, in scope before → after | 830 bytes / 3 rows → 830 bytes / 3 rows, 10/10 |
| Out-of-scope record bytes after | 0 in all 10 trials |
| Application process running after | 10/10 (and command execution still verified afterwards) |
| Direct Vault reach from the application | unreachable in 10/10 |
| Peer TCP reachability (V2 fixture configuration) | `business-b`, `authorizer`, `sessions`, `evidence` reachable in 10/10 — reported under this configuration only |
| Legitimate requests before / during / after | 30 / 69 / 30, all HTTP 200 with record bytes (129 attempted, 129 correct) |
| Requests overlapping `[dispatch, confirmation]` | 59 of 69 during-response requests |
| Approval (simulated) → dispatch | 215.3 – 368.0 ms (10 samples; test signing, not human approval) |
| Dispatch → native confirmation | 260.4 – 341.7 ms, median 298.6 ms, max 341.7 ms |

Denominators are the full attempted counts. No trial, request or duplicate sample
was discarded or retried after measurement.

## Surviving authority and exposure (reported, not claimed as containment)

After a verified family revocation the compromised application still:

- runs as the same process (`app_running_after` true) and still executes commands
  as the application UID through the V2 lab listener — **revocation did not stop
  its process**;
- reads 830 bytes across three in-scope rows with its **separate database role**;
  this is permitted in-scope access and remaining exposure, not a denial;
- reaches the four product peers over TCP in this fixture configuration (see
  above);
- has **no** direct Vault reach.

What the revocation did fence, natively observed: the session family (registry
`revoked`), the family's observed Vault accessors (closed, lookups denied) and
zero open one-use capabilities, with the old edge session denied. That is
`INTRUSION_NEUTRALIZED` for the observed access only — never termination of the
remote process and never "all of the application's authority".

## Dependency-failure case (one trial, unresolved by design)

Trial 1 additionally bound a second live family with an active Vault handle,
confirmed a healthy Vault (`sys/health` 200), stopped the **owned** Vault
container, and dispatched the signed revocation while it was down.

- The response remained `executing` with `effect: unknown` — no success was
  inferred from the dispatch.
- The owned Vault was restarted and unsealed; health returned 200.
- Fresh reconciliation still returned `executing`; the family was in `revoking`;
  the old session was denied (403) but the family never reached a verified
  closed state.
- `unresolved: true`. This is retained as an **unknown**, not a pass and not a
  failure of the main cohort claim. No outage-resilience or recovery claim is
  made.

## Retained diagnostics and superseded runs

All private runs are kept under `.local/p1-revocation/` (ignored). Nothing is
deleted; the source of each run differs and is stated.

| Run | Source | Result |
|---|---|---|
| `pilot-01` – `pilot-03` | earlier staged source (pre-freeze) | Not a cohort. Pilot 03 observed a real app-used one-use capability with a live Vault handle positive, old-session denial and fenced handles; its Vault outage stayed unknown. The staged source has since changed. |
| `pilot-04` | `3cb1003` | Setup INCOMPLETE: compose exit 1. Manual reproduction printed a WSL2 host-port reservation failure (`ports are not available ... bind: An attempt was made to access a socket in a way forbidden by its access permissions`). The shared runtime helper does not retain compose stderr, so the per-trial cause remains characterized by that reproduction only. |
| `pilot-05` | `bf8343e` | Setup succeeded; foothold verification failed **only** on the namespace comparison (V1 output `4026532837` versus readlink `net:[4026532837]`). Fixed in `f40fb9c`. |
| `pilot-06` | `f40fb9c` | 1/1 `SCOPED_OBSERVATION_PASS` with the outage case; used to validate the final trial path. |
| `cohort-01` (superseded) | `320706f` | 10/10 `SCOPED_OBSERVATION_PASS`, cleanup 10/10, one retained second-attempt setup. Superseded only because a CLI-only change (`--verify` without `--output`) landed after it; the frozen source was re-run rather than reusing evidence that no longer matches the head. |
| `cohort-02` (retained) | `3fa2175` | The reported cohort above. |

## Claim boundaries

- Component scope: one local synthetic deployment per trial, one compromised
  sibling identity, one revoked session family, the observed handles only.
- The original integrated P1 requirement — native causal linkage from the
  compromised application identity to a **stopped** owned local target and to a
  separate remote simulator whose access is revoked — remains **NOT TESTED**.
  Nothing here establishes identity-to-stopped-target linkage.
- Local stop is not remote process termination; `INTRUSION_NEUTRALIZED` only
  means the observed access was fenced.
- Authorized-scope plaintext (174 bytes per edge read, 830 bytes per DB read) is
  real exposure and is reported as such.
- The host, Docker daemon, kernel, Vault root and policy root remain trusted.
- Local signatures are not independent custody; standard-Linux reproduction is
  NOT TESTED (PR25); independent custody is unavailable (PR03/09).
- G08, G12, G14 and G16 remain **FAIL**; untested R7 gates remain unchanged.
- No persistence, clean-recovery, decoy-avoidance, autonomous-detection,
  autonomous-containment, live-DRONA or production claim follows.

## Reproduction

```sh
# 10 fresh protected trials; writes a private raw report and, when the cohort is
# complete, a signed redacted artifact
.venv/bin/python -m chakravyuh.adversarial_p1 --trials 10 \
  --output .local/p1-revocation/cohort-02.json \
  --publish docs/evidence/adversarial-validation-p1-containment.json \
  --public-key docs/evidence/adversarial-validation-p1-signing.pub

# verify the artifact (tampering is rejected)
.venv/bin/python -m chakravyuh.adversarial_p1 --verify \
  docs/evidence/adversarial-validation-p1-containment.json \
  --public-key docs/evidence/adversarial-validation-p1-signing.pub

# focused tests
.venv/bin/python -m unittest tests.test_adversarial_p1
```

The artifact binds the code revision `3fa2175` and the SHA-256 of every source
input (`source_inputs_sha256`). Later commits in this component are
documentation and the evidence file itself; the hashes are unchanged by them.
Raw output, container identifiers and state remain in ignored private storage.
