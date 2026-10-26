# Response policy v3 — author self-review

Author review of the component diff from merged `9a47c9a` through implementation
`be7f2de` and its accompanying documentation/evidence. This is not independent
approval. Final pushed-head DeepSeek review and merge remain pending.

Three genuine wrong-scope denials caused a prelabelled benign family to lose
permitted access under policy v2. Policy v3 requires a separate operator signature
for all disruptive actions. It preserves evidence freshness, live target/epoch
binding, native authorization/Vault isolation, replay restrictions and the closed
action vocabulary. There is no qualified unattended trigger: G01 remains
NOT TESTED, with its original targets intact. Fixture approval latency cannot
close that gap. Pending approval can leave stolen credentials with their existing
in-scope authority; forbidden cross-scope access remains independently denied.

Reviewed action/result and verifier changes: family-only revocation reports
INTRUSION_NEUTRALIZED even with an associated instance; stopped-process labels
still require native stop evidence. The verifier supports the existing admin
principal and chooses lookup authority from each operation's resource service,
with positive controls and matching credential principal. Missing resource,
accessor or closure context stays unverified. The export schema admits only
canonical finite scope lists. Old-policy stores are rejected without mutation;
no implicit migration, replacement of unresolved history or replay is introduced.

Full 382 unit tests passed at `927b375` in 75.773 seconds. Only the prerequisite
and offline-DRONA probe files changed afterward among production/runtime/test
inputs; production and unit-test files are identical. The retained native cohorts
are prerequisite 24, broker 34, operator 41, offline DRONA 21, browser 49 and
supervisor 30 checks. The supervisor retained 100 local stops, 100 remote
neutralizations and 500 benign reads, with all five scoped quantitative checks
passing. Exact revisions, timings, signed sources and cleanup are in
[the component report](../response-approval-policy-v3.md) and
[lossless archive](../evidence/response-policy-v3-qualification/index.json).

Failures remain visible: the first prerequisite export lacked three admin
correlations; the corrected bounded readiness predicate collects all eight
without replaying business requests. The first browser wrapper held a lease
needed by the embedded scenario runner; the corrected diagnostic wrapper leaves
that lease to the actual runner, with orchestration serialization. Its initial
launch response was not retained. The first supervisor author-verifier comparison
used incompatible quantile field names; the corrected mapping verified identical
raw evidence. No failure was erased or hidden by rerunning a measured cohort.

Limits: author-run WSL2 evidence is not independent Linux reproduction or custody.
Broker/supervisor benign observations lack collector linkage. Current exposure
measurements do not establish complete wire disclosure. Broader false-positive,
in-flight, crash-recovery and sustained journal/latency obligations remain.
DRONA's 200 crafted replies are offline fixtures; the live cohort is blocked on
replacement credentials after the retained failed pilot. The existing CEO demo
has not been migrated or restarted. Policy-store cutover requires preserving and
reconciling old intents as described in the component report.

Self-review found obsolete policy-v2 descriptions in four current guides; they
now describe current approval/result semantics while retaining historical findings.
No locked specification or quantitative target changed. Known-secret scanning
covered raw uncompressed native reports and publication metadata before copying
the archive; staged diff scanning is also required before push. Final independent
review must assess the approval tradeoff, retained failures and bounded limitations.
