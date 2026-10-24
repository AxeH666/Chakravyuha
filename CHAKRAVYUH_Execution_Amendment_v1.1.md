# CHAKRAVYUH execution amendment v1.1

Decision EA-01, 25 October 2026 (Asia/Kolkata), explicitly authorized by the owner
in this conversation. Applies to execution/merge ordering, not product targets.

The owner instructed: “if something isnt budging too much, then bypass it and note
it down in limitations.md” and requested completion of the remaining PoC PRs with
benchmarking and documentation hygiene. This supersedes the prior blanket rule
that every unresolved component failure prevents dependent implementation.

Proceed after focused investigation with bounded, documented availability,
performance, infrastructure and integration limitations. Preserve the failed
result, its impact and a concrete follow-up. Independently review whether the
component remains usable for subsequent work. No weakened enforcement, removed
functional layer, invented measurement, waived security boundary or false PASS
is authorized. The locked v1.0 requirements and denominators remain unchanged.

EA-01 specifically accepts continued development after PR13's retained 1-of-41
legitimate HTTP503, without claiming its cause is fixed. The subsequent one-shot
verification passed 127 unit and 88 native checks, including 40/40 legitimate
reads and recovery. Those observations support continuing the local build; they
do not erase the failed cohort or establish complete G14/G16 acceptance.

The two v1.0 documents remain historical locked sources. `AGENTS.md` carries this
execution rule; `LIMITATIONS.md` carries observations; `Future Work.md` carries
remaining requirements; `IMPLEMENTATION_PLAN.md` carries actual work and review.
No public deployment, paid-provider usage, host reconfiguration, or platform
safeguard bypass is authorized by this amendment.
