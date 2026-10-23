# PR 01 self-review

Scope: locked acceptance contract, evidence-envelope foundation and execution
plan corrections. No backend defense or product acceptance is claimed.

Reviewed the source-to-manifest mapping (D01–D15, sections 1–26, §12 bullets,
seven layers/eight screens, A–T/16 BO scenarios, twenty thresholds, depth checks,
adverse cases and offline critical subset). Threshold changes and removal of
offline cases are blocked by a pinned contract digest, in addition to source
digests and explicit threshold regression tests. Exploratory deception targets
remain distinct from blocking security gates.

Reviewed failure accounting: exact paired cohort membership, no duplicate/retry
substitution, no empty denominator, unknown/failed observations nonzero, no
product PASS code path, in-scope/out-of-scope exposure separate, actual exit
versus requested stop distinct, and remote heartbeat distinct from local exit.

Reviewed parser/input boundaries: strict JSON duplicate-key/nonfinite rejection,
relative non-symlink artifact paths and digest checks, missing evidence rejection,
no supplied credential values included in error messages. Fixed boolean schema
versions and oversized numeric values found during self-review.

Validation: `python3 -m unittest discover -s tests -v` (28 tests),
`python3 -m chakravyuh.acceptance inventory`, and `git diff --check`.
These are harness tests; every product gate remains NOT TESTED.

Limitations: envelope hashes are not authenticity or runtime proof; caller-owned
cohorts need future signed pre-execution custody; actual control-specific
verifiers and full scorecard calculation are later components. Independent
review must occur after push and cover the actual PR head before merge.
