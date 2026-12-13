# Performance decision 0001 · Protected request latency

12 December 2026 · Design investigation authorized. Disposition proposed for independent review. Runtime and acceptance contract changes require separate approval.

## Decision

Retain the current enforcement boundaries. Advance a performance design only when an ordinary, matched comparison shows a credible path to the original G16 budget while the security barriers remain active. Removing any one measured cost category leaves a protected p95 above the ordinary G16 budget in this replay. The arithmetic describes the observed timing distribution. It leaves open changes that affect multiple intervals or scheduling.

G14 remains a separate engineering objective. Test whether shortening occupied admission slots improves legitimate completion before changing admission policy. The two slots, edge rate accounting and independent execution guard are part of the experiment's fixed controls. No candidate identified in this investigation deserves implementation on the strength of its measured savings alone.

[Native operating capacity and signed inputs](native-operating-capacity-20261212.md) · [Frozen workload](lp07.md)

## What the retained requests permit us to conclude

The ordinary 12,000-request comparison measured 30.754 ms protected p95 and 5.570 ms baseline p95. G16 allowed 6.684 ms. This decision uses that ordinary run for feasibility context. The separate instrumented capture uses 72 protected requests, evenly split between reads and updates, with 72 matching baseline requests. The capture's 144 measured rows and 72 controls completed exactly. Its traced p95 was 30.342 ms protected and 10.014 ms baseline. Tracing and the smaller sample affected those distributions.

For each subtraction below, remove the selected measured intervals from each protected request and then recompute the mixed p95. These subtractions include useful and mandatory work. They are deliberately generous sensitivity calculations and confer no performance or security credit.

| Time removed in arithmetic only | Remaining protected p95 |
|---|---:|
| None | 30.342 ms |
| All other PostgreSQL work | 21.071 ms |
| All durable authorization evidence and journal work | 23.307 ms |
| All policy and Vault round trips | 25.313 ms |
| All client TLS, internal HTTP and unattributed network intervals | 26.291 ms |
| All other PostgreSQL work and durable evidence | 13.550 ms |
| All other PostgreSQL work, durable evidence, policy and Vault | 8.188 ms |

The application receipt query took 0.175 ms p95 in the successful traced execution path. Subtracting the whole statement leaves 30.235 ms protected p95. The entire registered-operation step took 1.840 ms p95, but its second SQL call alone took 0.213 ms p95. Subtracting the entire second call leaves 30.215 ms. Both calculations overstate the savings from eliminating a network round trip while retaining the database work. They also provide no evidence about savings under a loaded guest. The remaining 8.188 ms in the broadest subtraction reflects the residual in this trace, while 6.684 ms comes from the independent ordinary replay. The comparison indicates scale and guides prioritization. It is not a measured physical floor.

[Redacted calculation and source binding](../evidence/protected-request-latency-adr-0001.json)

## Candidate disposition

| Candidate | Disposition and trade-off |
|---|---|
| Narrow SQL call consolidation inside an existing transaction | Hold pending a loaded timing profile that shows a meaningful share of occupied slot time. Reusing the exact current operation-registration lock order and durable insert can avoid a client turn, while the measured insert call is small. The separate native receipt remains required. A single-statement rewrite of the fence and receipt query would need a visibility proof when fencing waits behind a business transaction, because the existing receipt query runs as a subsequent statement. |
| Faster synchronous storage and reduced scheduling interference | The next falsifiable design comparison. Use a genuinely distinct supported storage or compute configuration and compare against its own matched baseline. Durable commit settings and process boundaries stay active. A faster baseline tightens the absolute incremental budget. Current quota and collector-placement repeats do not justify another identical run. |
| Repartitioning commits or moving fresh decisions across process boundaries | Hold as a versioned architecture option. It would affect crash recovery, trust separation and the definition of a correctly admitted or completed request. A design must name the independent owners and failure semantics at each durability point and show a credible budget before runtime work. |
| Existing R5 journal candidate, longer admission waits, or authorizer quota increase alone | Retain as historical experimental results. No change to the live path. The R5 result and its bounded crash checks leave the full performance and security qualification unmet. |

## Qualification sequence for a viable candidate

1. Pin the current source, image digests, hardware and actual durability settings. A new matched storage or compute comparison must identify what changed and capture storage and scheduler measurements in both arms. Preserve the fixed route mix, pacing, successful response requirements, setup controls and failed rows. Start with a single ordinary reduced cohort as a feasibility check. If it shows no plausible headroom on the original ratio, record the result and stop that branch of investigation.
2. A loaded G14 diagnosis must join slot hold time and prepared/effect/cleanup periods without extending the lease or altering admission. A specific correction must shorten the occupied stage in both workload mixes. Run the original 10/25/50 requests/s cells against their matched baselines before claiming capacity. Retain all scheduled requests, including timeouts, 429s and drops. The per-gate requirement stays 99% legitimate completion.
3. Before any protocol change, preserve fresh edge and execution authorization, native principal/family guard and output fence, independently signed and correlated evidence, Vault role and resource scope, and native operation receipts. Preserve authorized approval and verify exact closure before treating a response as completed. Register the recoverable operation before downstream authority can be created. Preserve uncertainty across incomplete commits or contradictory proofs. A proposed new version must map its interruption boundaries to the current recovery table, including when new records cannot be safely read by an older binary.
4. Run the original ordinary LP-07 set of 12,000 exact measured requests and 72 setup controls on the final source. Require ≤20% protected mixed p95 overhead against that run's baseline, with the original live policy, synchronous evidence and durability. Also run the original matched capacity and native security cohorts, covering read/update/delete, current and historical record formats, fail-closed dependency faults, interrupted recovery, independent readback and revocation. Independently review the exact source and original evidence before adoption.

The design investigation is complete at this evidence revision. A material protocol or transaction-boundary change needs a new owner decision naming the selected design and its proof. A distinct supported comparison platform would make the remaining hardware hypothesis testable. The current release retains failed G14 and G16, the historical failed observations and the existing approval path.

The available Ubuntu guest subsequently compared two virtual disk layouts on
its existing physical drive. Neither arm showed credible headroom. [Storage
layout follow-up](native-storage-layout-diagnostic-20261212.md)
