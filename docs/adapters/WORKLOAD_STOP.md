# Owned Docker workload stop

D3 adds the explicit `owned-docker-workload-v1` broker profile and a restricted
helper operation. The existing broker remains policy v3 by default. Its policy
hash, request IDs, signatures, session revocation and downstream fencing
predicates retain their meaning. Existing databases cannot be reopened under
the new policy. No fake session family or Treasury observation is created.

The initial exercise proves reusable authorized containment during an owner
suspension window. It does not establish an intrusion, attack attribution or
application credential revocation. After two-application reuse, the next
functional objective remains a genuine evidence-backed security event and
verified response on an independently deployed application.

## Authority and eligibility

The owner enrolls the application independently and signs one immutable window
through `Windows.enroll`. The window names the active registration revision,
exact workload/native binding, a private probe-configuration digest, allowed
time interval and stop grace period. The owner attests exclusive lifecycle
control over a disposable single-replica target. Only workloads with restart
disabled are eligible. Network and storage registrations remain observation
only. A sibling is eligible only if separately designated by the owner.

The broker is constructed explicitly as `WorkloadBroker`. It reuses the existing
broker's bounded intent hashing, approval transaction, durable state/journal
and signed checkpoint. Its workload context, dispatch and verification are
separate finite implementations. No manifest, model proposal or HTTP field
selects a validator or changes policy. Kubernetes, AI, network and CCTV keep
their interfaces and qualification roadmap in the [architecture](ARCHITECTURE.md).

| Authority | Required proof and boundary |
|---|---|
| Deployment owner | Separate enrollment/window signer. Private registry writer. Active registration and window checked by broker and helper. |
| Observation source | Signed matched running native snapshot taken inside the window, no older than 120 seconds. Snapshot provenance supplies no intrusion claim. |
| Application verifier | Separate signing key. Successful exact-content target read and independent positive control before approval, bound to the registered probe configuration. |
| Operator | Separate signed request/policy approval, at most 60 seconds ahead. No automatic actions. Test signatures stay labeled. |
| Broker | Distinct signed ticket with request, evidence, approval, audience and deadline of at most 30 seconds, capped by window and approval expiry. |
| Host integration | Independently checks every preceding authority, fresh native identity/state and one replica before consuming a durable one-use target/window claim. Fixed full-ID stop with the registered grace period only. |

All six signing authorities must use different keys. Broker and helper persist
their authority-key binding and refuse silent reconfiguration on reopening.
The broker never has the owner/operator/verifier signing keys. Read clients
have only their own TLS leaf credentials. The helper alone has the daemon
socket, observation signer, receipt signer and private claim store.

Windows last at most one hour. Grace is 1–120 seconds. The helper rechecks
expiry after native inspection and after durable claim persistence, immediately
before the native call. Owner retirement
of either window or registration closes new action eligibility. Evidence and
approval must still be valid at dispatch. A later read-only reconciliation can
verify a previously authorized effect after window retirement/expiry by
checking the original signed chronology.

## Native boundary and one-use behavior

The helper starts in observation-only mode. Enable mutation only with
`--enable-stop`, pinned broker/operator/verifier public-key files and a private
`receipt.key` in its server key directory. Its existing server certificate,
observation key, active registry and persistent state remain required.

```sh
python -m runtime.docker_adapter_host \
  --registry /config/registry.sqlite --owner-public /config/owner.pub \
  --system OWNER_SYSTEM_ID --keys /keys --state /state \
  --enable-stop --broker-public /config/broker.pub \
  --operator-public /config/operator.pub --verifier-public /config/verifier.pub
```

This is the command inside the isolated owner-managed helper, with the mounts
and restrictions described in the [Docker runbook](DOCKER.md). It is not an
application deployment command. Only the `adapter-broker` mTLS role can POST to
`/dispatch`. The only operations are `stop` with a signed ticket, and read-only
`status` with a broker-derived request ID. Broker credentials cannot use the
observation route. Observers/verifiers cannot use the mutation route.

The helper exposes no start, restart, create, remove, exec, signal selection,
raw Docker path, arbitrary daemon selection or filesystem reader. Input has
closed schemas and byte bounds. TLS/framing deadlines and connection capacity
reuse the existing transport. A bounded authenticated stop can await the
registered grace period without extending the unauthenticated body budget.

Before the side effect, both broker and helper persist canonical engine/native
and window reservations. Different aliases, requests or evidence do not obtain
a second claim. Claims survive process/helper restart. An uncertain send is
never retried. Reservations remain held, including refused or uncertain sends
after broker claim. The conservative recovery procedure is owner reconciliation
and a newly created container generation with a new registration/window. The
adapter has no automatic reservation-release or recovery authority.

Enrollment, retirement, window updates and helper mutation share a nonblocking
`lifecycle.lock`. The deployment owner must take this same advisory lock around
manual lifecycle changes during a grant. It cannot constrain a hostile Docker
administrator or an external orchestrator. Docker stop has no atomic
generation-conditional operation. One cooperating lifecycle writer, no restart
policy and no reconciling controller are lab prerequisites. If they cannot be
established, leave action disabled. The daemon/helper/deployer remain explicit
trust roots. [Docker Engine API 1.51](https://docs.docker.com/reference/api/engine/version/v1.51/) ·
[Restart policies](https://docs.docker.com/engine/containers/start-containers-automatically/) ·
[Advisory flock](https://docs.python.org/3.12/library/fcntl.html#fcntl.flock)

## Outcome verification and uncertainty

A stop API reply produces `executed`, awaiting independent verification. Only
`WORKLOAD_INSTANCE_STOPPED` can result from this profile. It requires:

1. The original signed reachable precondition, owner window and operator
   approval, plus a durable broker claim and helper receipt for the same intent.
2. The native finish timestamp inside that dispatch interval on the enrolled
   start generation. Three separate fresh observations show `exited`,
   `Running=false`, PID zero and the exact original binding. Service inventory
   must still contain exactly that instance.
3. Three failed direct target connections, each with a reachable exact-content
   independent application control, at least one second apart. A wrong HTTP 200,
   generic HTTP error, truncated/stalled response or failed control does not qualify as a stopped endpoint.
4. Fresh matched running observations of every enrolled workload sibling at
   each sample. Missing, contradictory, repeated or stale evidence fails.

The verifier uses its own read credential and signing key. Its HTTP endpoints,
headers and expected synthetic-content hashes are private owner configuration,
never proposal fields. It follows no redirects and uses no ambient proxy.
Native readbacks still share the trusted helper/daemon. Application/control
reads provide the additional source. This is local evidence, with independent
external custody still unavailable.

Lost reply after a persisted receipt can recover through status and fresh
verification. Helper interruption after claim without a completed receipt stays
unknown even if a container later appears exited. A prior unrelated exit,
missing target, application outage with a running container or replacement
cannot establish this outcome. Fresh contradiction downgrades a current
verified claim. `get` and `describe` explicitly return historical observations.
`reconcile` is the current-state path and never redispatches.

No workload stop earns `AGENT_INSTANCE_TERMINATED` or
`INTRUSION_NEUTRALIZED`. The original revocation, protected-access denial and
resource-handle fencing checks still apply to those historical contracts.

## Qualification

Run focused conformance and original broker regression tests first:

```sh
.venv/bin/python -m unittest tests.test_workload_broker \
  tests.test_docker_adapter tests.test_policy_binding \
  tests.test_response_broker tests.test_response_verification
```

The native qualifier creates a unique internal network, disposable target,
sibling, independent HTTP control and separate helper/client containers. It
uses the already cached pinned evidence runtime. No Twenty action grant is
created and no application source is modified.

```sh
PYTHONPATH=. .venv/bin/python tools/qualify_workload_stop.py \
  --output .local/adapter-d3/native-NEW.json
```

It retains wrong-target/profile refusals, same-ID restart and replica ambiguity,
window retirement, a deliberately dropped completed reply, helper restart,
three native/application/control samples, contradictory proof and a helper
killed during an actual native stop. It checks read-only reconciliation and
exact owned cleanup. Failed development runs remain alongside the corrected
candidate. The D3 evidence index records the final source and measured scope.

D4 report/view integration, D5 full Twenty qualification and D6 independent
Paperless reuse remain separate packages. The first application grant follows
independent D3 review. Native fixture success alone supplies no portable Linux,
production, intrusion-detection or locked V1 acceptance claim.


## Corrected native qualification — 25 November 2026

D3 corrected source `75b3276` passed **34 native checks** on disposable owned
HTTP containers. Seven registration revisions, six signed windows/approvals,
the three-sample proof and 42-entry broker journal/checkpoint verified. A real
claim-store delay crossed approval expiry: the claim remained consumed and the
target stayed running. A reachable substitute with a truncated HTTP 200 could
not verify a stop. Helper interruption without a completed receipt remained
unknown even when the container exited. All windows and registration were
retired before exact fixture cleanup. No containers/networks remained.

The final focused suite passed **59/59**. The prior default observation-only
helper regression passed **25/25** on all seven Twenty assets. Twenty remains
intact without an action grant. The measured execution interval was
3,963.688 ms including isolated client overhead. This is a single
characterization sample, not a performance acceptance cohort.

Separate reviewer `/root/d3_review` blocked prior head `7bfd0b0` on duplicate
state clobber, post-claim expiry and reachable-invalid HTTP classification,
despite its 1,137-test and 30-check native passes. All three were corrected and
have deterministic regressions. Earlier focused failures and both prior native
runs remain retained. Full final regression and corrected pushed-head review
are recorded on [PR #129](https://github.com/AxeH666/Chakravyuha/pull/129)
before merge. D4–D6 remain sequential, with no locked acceptance credit.

[Signed evidence and full attempt index](../evidence/adapter-d3-workload-stop.json)
