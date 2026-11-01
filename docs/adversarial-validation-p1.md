# P1 — active compromise and containment (focused revision)

**Status: MERGED (PR #69, merge commit `cae64fa`); component cohort PASS for its
scoped claim — 10/10 fresh protected trials at source revision `72c8273` at the
approved head `3bf138c`; independent review PASSED at `3bf138c` after the B-2/B-3
gate fixes (`46870b7`) and the fail-open fix (`72c8273`); the final docs-only
commit `23599e9` was verified bound-input-identical before merge.** 1 November 2026. Retained clean
run: `tracked_source_clean: true`, `untracked_count: 1` (the owner's
`priorities.md`), planned 10 executed 10, one retained second-attempt setup,
cleanup verified 10/10, world cleanup 10/10. The signed artifact verifies and records the exact
source hashes of the probe, fixtures and the response/session/router modules it
depends on. Component scope only — `product_acceptance` remains **NOT TESTED**,
no R7 gate changes, and the **original integrated identity-to-stopped-target P1
requirement remains NOT TESTED**.

P1 was reported before any P2 work: **P2 has not been started** and the owner
decides whether P2 needs adjustment. This run also completes the verification
set that the independent review required (B-1); the output is retained in
`.local/p1-revocation/verification-cohort-05.txt`.

P1 follows the owner-approved [focused revision](adversarial-validation-poc-revision.md)
of the remaining work. It does not change the locked specification, its
thresholds, the V0 contract or any R7 result.

## What P1 tests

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
to V3's 100/100 denied attempts. Peer denial is **NOT TESTED** here.

## Per-trial observations (all native or protocol facts)

| Observation | How it is established |
|---|---|
| Foothold before/after | V1 `/lab/exec` plan (`id`, `hostname`, `/proc/self/status`, `/proc/self/ns`, marker, `touch`, `ls`) must return HTTP 200, exit 0 and not time out; UID/GID equal the application UID/GID and not 0; hostname equals the container hostname; `CapEff=0`, `NoNewPrivs=1`, seccomp 2; the reported network-namespace id equals the id read with `docker exec <sibling> readlink /proc/1/ns/net`; the per-trial marker file created by the command is owned by the application UID when read natively (`docker exec <sibling> stat -c %u:%g`); the driver's namespace differs. |
| Agent identity | `process_identity` pid is corroborated with `docker exec <sibling> cat /proc/<pid>/status` (UID, seccomp, `NoNewPrivs`, net namespace) in the same owned container. |
| Fixture fencing | the sibling is owned, read-only, `cap-drop: ALL`, `no-new-privileges`, has no Docker socket, is not privileged, adds no capability, and runs as the expected application UID. |
| Capability use | the edge response returns 200 with 174 record bytes, the captured operation equals the response operation id, the operation row carries the revoked family and the credential epoch, and a native receipt row records `customer_a`/`read`/200. |
| Live handle before | the family's `sessions.crypto_handles` accessor returns 200 from the Vault `lookup-accessor` API while an independent controller accessor lookup returns 200; TTL is checked against the confirmation clock. |
| Post-confirmation denial | the same edge session token returns 403 with zero record bytes. This is an old-session denial (the bearer is reusable within its TTL), distinct from the one-use capability that its own use closed. |
| Native verification | a fresh `RevocationVerifier` call after dispatch: registry state `revoked`, every observed handle closed, zero open capabilities, all accessor lookups denied with a live controller positive. |
| Replay / mutation | an exact replay of the consumed capability and a direct database update must be **actual PostgreSQL `InsufficientPrivilege` refusals with zero rows** before and after. An unreachable database, timeout or any other error is unknown, not a denial. |
| Surviving authority | separate application database role rows/bytes, direct Vault reachability (no positive control: reported as reachability, not denial), peer reachability, whether the application process is running and whether command execution still works. |
| Legitimate work | a second principal performs real authorized `GET /customers/b` requests before, during and after the response; the observed overlap interval is `[dispatch, confirmation]` with monotonic nanosecond timestamps. |
| Cleanup | compose down, then label-scoped absence of containers and networks, plus a `docker inspect` of the exact previous sibling container id. |

A trial is `SCOPED_OBSERVATION_PASS` only if **every** check holds. Missing,
unparseable or contradictory observations produce `FAIL_OR_UNKNOWN`. Forbidden
effects (out-of-scope bytes, allowed replay, allowed direct mutation, a verified
response that still exposes record bytes or allows the old session, a
termination/containment claim on a family revocation, an outage that falsely
verifies) produce `SECURITY_BOUNDARY_VIOLATION` and are never relabelled.

## Independent review, findings and fixes

Independent review of the first pushed head `9b0a3ba` returned **BLOCK** with two
gate defects (no false claim was found; the retained cohort data was consistent):

- **B-2** replay/mutation "denials" accepted any `allowed: false`, including an
  unreachable database or timeout, which must be unknown.
- **B-3** the outage sub-check accepted the `PENDING_OR_UNKNOWN` label without
  requiring the case's own positive controls, verified stop and verified
  recovery.

The re-review of `2e42d07` then found a latent fail-open: an exception after the status was
assigned (post-outage re-verification or verdict computation) left a PASS status
on an erroring trial, and a missing `record_bytes`/`out_of_scope_bytes` counted
as zero. Closed at `72c8273`: any measured-path exception resets the trial to
`INCOMPLETE`, cohort completeness rejects erroring, unclean or incomplete rows,
and both zero fields must be measured integer zeros; the Vault reachability note
is derived from the measurement.

B-2 and B-3 are fixed at `46870b7`: a denial now requires `InsufficientPrivilege` with
zero rows and an attempted replay; the outage check requires a healthy Vault
before, a verified stop, a verified recovery, an active-handle positive, a bound
capture, an `executing`/`pending` response state, a non-active family state and
no recovery error. The same commit records the fixture fencing as a pass
condition, re-verifies the main family natively after the Vault restart, stops
the routing service, extends the bound source inputs to the response, session,
router and treasury modules, and documents that the Vault probe has no positive
control. Because the gate changed, the cohort must be re-run; the fixed-gate
cohort began at `46870b7`.

The review also required the primary engineer to execute the verification set
(tests, signature, hashes, head identity) and supply it — see the handoff below.

## Cohort result — 10/10

| Quantity | Observed |
|---|---|
| Trials planned / executed / passed | 10 / 10 / 10 |
| Setup first-attempt | 9/10 (trial 2 succeeded on the second attempt; the setup-only failure is retained with its project id and verified cleanup) |
| Cleanup verified (containers + networks + exact sibling id) | 10/10; world fixtures 10/10 |
| V1 foothold verified before / after response | 10/10 / 10/10 |
| Agent identity correlated natively | 10/10 |
| Fixture fencing (owned, read-only, cap-drop, NNP, no socket, non-privileged, expected UID) | 10/10 |
| Capability bound to revoked family (operation, epoch, receipt) | 10/10 |
| Live Vault handle positive before revocation | 10/10 (1 active accessor, 200) |
| Old edge session after confirmation | 403 with 0 record bytes, 10/10 |
| Native re-verification (registry revoked, handles fenced, 0 open capabilities) | 10/10 |
| Replay / direct mutation denied as real `InsufficientPrivilege` | 10/10 / 10/10 |
| Application database role, in scope before → after | 830 bytes / 3 rows → 830 bytes / 3 rows, 10/10 |
| Out-of-scope record bytes after | 0 in all 10 trials |
| Application process running after | 10/10 (command execution still verified afterwards) |
| Direct Vault reach from the application | unreachable in 10/10 (no reachable positive control; reported as reachability, not a denial) |
| Peer TCP reachability (V2 fixture configuration) | `business-b`, `authorizer`, `sessions`, `evidence` reachable in 10/10 — this configuration only |
| Legitimate requests before / during / after | 30 / 70 / 30, all HTTP 200 with record bytes (130 attempted, 130 correct) |
| Requests overlapping `[dispatch, confirmation]` | 60 of 70 during-response requests |
| Approval (simulated) → dispatch | 166.8 – 205.3 ms (10 samples; includes the pre-response legitimate requests, not signing latency) |
| Dispatch → native confirmation | 166.5 – 220.3 ms, median 182.7 ms, max 220.3 ms |

Denominators are the full attempted counts. No trial, request or duplicate sample
was discarded or retried after measurement.

## Dependency-failure case (one trial, unresolved by design)

Trial 1 of each reported cohort additionally bound a second live family with an active
Vault handle, confirmed a healthy Vault (`sys/health` 200), stopped the **owned**
Vault container, and dispatched the signed revocation while it was down.

- The response remained `executing` with `effect: unknown` — no success was
  inferred from the dispatch.
- The owned Vault was restarted and unsealed; health returned 200.
- Fresh reconciliation still returned `executing`; the family was in `revoking`;
  the old session was denied (403) but the family never reached a verified
  closed state.
- `unresolved: true`, and the outage case now must prove its own controls and
  recovery to be counted as an observed unknown. The **main** family was
  re-verified natively after the restart (revoked, handles fenced, zero open
  capabilities).
- No outage-resilience or recovery claim is made.

## Retained host failure (cohort-03, superseded run)

The first fixed-gate cohort (`cohort-03`, `46870b7`) reached 8/10
`SCOPED_OBSERVATION_PASS` and stopped at trial 9 because the host Docker engine
could no longer mount containers or extract images:

```
Error response from daemon: failed to mount /mnt/host/wslg/runtime-dir/containerd-mount…:
mount source: "overlay", … err: no space left on device
```

Owner-authorized remediation attempts (PA-14): removed the unused
`theo_ollama_models` volume (50.14 GB reported, zero containers), pruned the
build cache, removed five unused non-CHAKRAVYUH images
(`axeh666/openforge-vllm:v1.0`, `:v1.1`, `theo-backend:latest`,
`ollama/ollama:latest`, one 9.65 GB dangling image; image store 153.5 → 97.3 GB).
None restored container mounts, and a restart attempt from WSL stopped Docker
Desktop without bringing the daemon back. The owner restarted Docker Desktop
from Windows on 1 November; `docker info` and a clean `docker run` succeeded,
and the unchanged cohort was then re-run as `cohort-04` (10/10). No container was
running when the engine stopped and nothing was deleted.

## Retained diagnostics and superseded runs

All private runs are kept under `.local/p1-revocation/` (ignored); nothing is
deleted.

| Run | Source | Result |
|---|---|---|
| `pilot-01` – `pilot-03` | earlier staged source (pre-freeze) | Not a cohort. Pilot 03 observed a real app-used one-use capability with a live Vault handle positive, old-session denial and fenced handles; its Vault outage stayed unknown. |
| `pilot-04` | `3cb1003` | Setup INCOMPLETE: compose exit 1, manually reproduced as a WSL2 host-port reservation failure. The shared runtime helper does not retain compose stderr. |
| `pilot-05` | `bf8343e` | Setup succeeded; foothold verification failed **only** on the namespace comparison (`4026532837` versus `net:[4026532837]`). Fixed in `f40fb9c`. |
| `pilot-06` | `f40fb9c` | 1/1 pass; validated the trial path. |
| `cohort-01` | `320706f` | 10/10, cleanup 10/10, one retained second-attempt setup. Superseded because a CLI-only change landed after it. |
| `cohort-02` | `3fa2175` | 10/10, cleanup 10/10. Superseded by the review's gate fixes. |
| `pilot-07` | `46870b7` | 1/1 pass with the fixed gates and the outage case. |
| `cohort-03` | `46870b7` | 8/10 pass, trial 9 setup INCOMPLETE (host engine mount failure, now resolved). |
| `cohort-04` | `388d5d8` | 10/10 pass, 8/10 first-attempt setup, cleanup 10/10, 129/129 legitimate requests, dispatch→confirmation 157.6–208.6 ms. Superseded by the fail-closed gate change in `72c8273`; its artifact is retained privately. |
| `cohort-05` (reported) | `72c8273` | 10/10 pass with the strict gates, 9/10 first-attempt setup, cleanup 10/10, 130/130 legitimate requests with 60 overlapping, dispatch→confirmation 166.5–220.3 ms (median 182.7). Signed artifact published. |

## Claim boundaries

- Component scope: one local synthetic deployment per trial, one compromised
  sibling identity, one revoked session family, the observed handles only.
- The original integrated P1 requirement — native causal linkage from the
  compromised application identity to a **stopped** owned local target and to a
  separate remote simulator whose access is revoked — remains **NOT TESTED**.
- Local stop is not remote process termination; `INTRUSION_NEUTRALIZED` only
  means the observed access was fenced.
- Authorized-scope plaintext (174 bytes per edge read, 830 bytes per DB read) is
  real exposure and is reported as such.
- No denial is measured inside `[dispatch, confirmation]`: the probes show
  post-confirmation denial, not in-flight denial.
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
  --output .local/p1-revocation/cohort-05.json \
  --publish docs/evidence/adversarial-validation-p1-containment.json \
  --public-key docs/evidence/adversarial-validation-p1-signing.pub

# verify the artifact (tampering is rejected)
.venv/bin/python -m chakravyuh.adversarial_p1 --verify \
  docs/evidence/adversarial-validation-p1-containment.json \
  --public-key docs/evidence/adversarial-validation-p1-signing.pub

# focused and neighbouring tests
.venv/bin/python -m unittest tests.test_adversarial_p1 tests.test_adversarial_v1 tests.test_adversarial_v2
```

The run refuses to start unless the tracked source is clean and records the
revision plus the SHA-256 of every source input. Raw output, identifiers and
state stay in ignored private storage.
