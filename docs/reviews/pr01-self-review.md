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

Independent review of initial pushed head `981dcc940d11318f985bfac5a13e75eca59529cd`
requested changes: exponent overflow bypassed finite-number parsing, and oversized
clock/integer or NUL-path inputs escaped the sanitized error response. Fixed
finite float parsing, bounded integers/clocks, invalid path checks and expected
parser exceptions. Added end-to-end regressions; an initial deep-JSON regression
failed because this interpreter accepted that depth, so an explicit 64-level
bound now enforces a reproducible limit. The revised suite has 29 tests.
Owner-requested `Future Work.md` and `pending_answers.md` track deferred validation
and questions; a documentation map records maintenance responsibilities. These
changes require re-review of the new pushed head before merge.

Re-review of `261868be1c16ef7fe5cfffeac7370cddaa55e46e` found residual filesystem
errors for overlong and surrogate-containing artifact paths. The complete
artifact-path boundary now normalizes expected filesystem/Unicode failures,
with CLI regressions checking sanitized stdout and empty stderr. Original
findings were confirmed fixed by the independent reviewer; approval remains
pending on this follow-up head.
