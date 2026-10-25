# PR16 self-review

Component: Poisoned Treasury. Base: `e7a525c`; implementation: `842e04e`.
This is author review, not independent approval.

- The composer calls the fixed encrypted business authorizer with the existing
  bearer. It has no added Vault/issuer credential or SQL privilege. Client
  headers cannot choose a target; only two read projections are supported.
- Synthetic contents are checked against owner-generated world provenance;
  caller-supplied classification/import data is never used as authority.
  Signed exports bind the family, world, resource and observed operation.
- Audit failure withholds the view. Raw credentials, protected private notes
  and projected data are absent from Treasury event records. Exact-token reuse
  does not invent a principal attribution or trigger automatic termination.
- Native source `842e04e` passes 46 checks, including real API/Vault/DB fake-key
  rejection, matched baseline/protected scope comparison, actual native effect
  receipt, six concurrent pairs, real audit-path failure/recovery, stopped-world
  denial, unchanged ciphertext and owned container/network cleanup. Source is
  committed and the report records `source_dirty: false` plus file hashes.
- Full unit suite passes 176 tests. An earlier focused run failed because the
  legacy router unit fixture constructed the object without its new optional
  Treasury field; the fixture was corrected and all tests rerun. No assertion
  was relaxed. Native exploratory runs 1 and 2 passed all their implemented checks (43 and
  45). Their raw reports remain private; `pr16-exploratory-history.json` records
  check results, source hashes, raw hashes and the added cases between runs.
- The initial router regression failed during Compose startup before functional
  checks; its report and cleanup observation remain under
  `.local/pr16-treasury/router-regression.json`. A same-source diagnostic rerun passed 42 named checks and cleanup, but recorded
  one concurrent reader transport error alongside 14 consistent successful
  reads. That error is retained, not counted as a successful request. The raw
  stdout contains one transport-handler unknown event; the extracted report
  and stdout hash/event manifest are committed. The startup failure cause
  remains unknown; no code changed between those runs.
- The `.openforge/` ignore addition was present as an uncommitted working-tree
  change at task start and is included unchanged in this PR.
  Both locked v1.0 documents are unchanged. Known-fixture credential/private
  marker and PEM scans found zero matches in the staged diff.

Prerequisite review by designated DeepSeek is recorded separately. Component
15's rollback ABA defect is bounded to operator mutations and explicitly
deferred under EA-01/FW-19; Treasury uses fresh creation and current bindings,
not rollback. This disposition requires the final independent reviewer's
assessment. PR15's raw historical report is retained; erroneous clean-head and
GitHub PR attribution claims are corrected without inventing a new result.

FW-02 independent custody, FW-18 routed load/revocation cohorts, FW-19 rollback,
full live-provider, standard Linux, full scorecard and deception effectiveness
remain incomplete. No full product PASS is claimed.
