# CEO validation — 25 October 2026

All 26 components were present on `main` at
`0ef92f7257417f63c9c3f5f454b0a21779923e63`; 25 GitHub PRs had merged because
component 15 entered by fast-forward. This is a corrective PR, not component 27.

The fresh full supported scenario collection ran 36 catalogue entries through
15 shared native probes: 14 probes passed (662 true named checks); business
failed before its first check. The original aggregate remains FAIL_OR_UNKNOWN.
All owned test fixtures were cleaned. Initial unit tests passed 309/309.
Initial automated demonstrations were mixed: one failed during Compose startup;
the second passed 49 browser/native and 24 PQC checks. Both signed packs remain.

A single focused business diagnostic at the original source established an
EACCES reading `/opt/chakra/chakravyuh/demo.py` as container UID 1000. COPY had
preserved a restrictive checkout mode in root-owned public framework source.
The original generic business failure lacks stderr, so its exact cause is not
retroactively asserted. The separate Compose startup failure is also unexplained.

The correction normalizes only the copied public framework tree inside the image
(files 0644, directories 0755). It preserves root ownership, UID 1000, read-only
runtime filesystems, private mounts, host file modes and all security assertions.
At committed runtime source `8d9cb2846bba7b567d552aab528f0992d6c82125`:

- 309 unit tests passed; the business probe passed all 44 checks with 647 verified
  signed records and 112 committed operations.
- Two fresh demonstrations each passed 49 browser/native and 24 PQC checks;
  embedded signature chains, file hashes and exact cleanup were verified.
- Six focused image checks reproduced unreadability using a fresh build of the
  original Dockerfile, then verified readability and denied writes in the corrected
  image. This is not the unavailable historical image. An earlier helper attempt
  could not resolve historical image IDs; its failure and verified cleanup remain.

Correction runs used a private passive subprocess observer that retained failed
command diagnostics and returned results unchanged. No thresholds, assertions,
timeouts or scenario inputs were changed. Public proof is in
[evidence/ceo-runtime-readability.json](evidence/ceo-runtime-readability.json) and
[evidence/ceo-image-permissions.json](evidence/ceo-image-permissions.json).
Raw evidence and local verification scripts are retained restrictively in
`.local/ceo-validation-20261025-171532/`. These are local custody signatures,
not independently controlled evidence storage.

The demonstrated controls include independent Vault authorization, routing and
deception, actual controlled process termination, remote access revocation while
the remote process survives, offline DRONA/broker rejection and signed incident
reporting. Seven visible rings do not establish complete live telemetry coverage.
An attacker with a still-valid scoped credential can read authorized data (the
fresh resource test at `0ef92f7`, run `de55dc0969224e09bf77ba571ecbec67`,
observed 165 in-scope plaintext bytes; see `fresh_stolen_grant_observation`
in the corrective evidence); decoy avoidance and bounded
availability remain relevant. No external target or live DRONA provider was used.

Two corrected walkthrough passes establish observed local repeatability, not a
startup invariant. Historical G14 and G16 failures remain; G15 has only its
specified local cohort result and 17 gates remain NOT TESTED in the historical
scorecard. Complete final-source matched benchmarks, broader scenario/exposure
and benign cohorts, native Linux, independent evidence/backup custody and an
approved live DRONA provider are still required. Full benchmarking is not ready.

The final exact-head designated DeepSeek review and merge will be recorded on
the corrective GitHub PR and in the private closure record before handoff. This document records
executed checks, not advance approval. Subsequent documentation-only changes do
not change the tested runtime inputs. The CEO's desktop launcher and local report
folder are owner-side convenience artifacts; they contain no credentials and
are not a new product feature. Closing the demo window cleans its owned fixtures;
reopening the launcher creates a fresh isolated demonstration.

Independent review found two non-blocking build limitations: nested host Python
bytecode is included in these images, outside the committed source fingerprints;
two sibling images still depend on readable host checkout modes. Both are retained
in LIMITATIONS/Future Work. Local repeated success does not establish clean-clone
image reproducibility. See [retained review](reviews/ceo-runtime-readability-review.md).
