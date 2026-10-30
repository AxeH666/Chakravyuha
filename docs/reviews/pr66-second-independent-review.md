# PR66 V2 — second independent review and disposition

**Reviewed head:** `496ea26d7963d02fcb2ebfe88ed2f134361a7d44`
**Artifact source:** `ad07527fec06e120af76094844a28d592861b6ce`
**Reviewer:** `chakravyuh-reviewer` subagent (DeepSeek V4.1 Flash 1017), separate
read-only session. **Not a separate human or GitHub identity.**
**Verdict:** **BLOCKED** on B1; the ten initial blocking findings were treated as
substantively closed or explicitly scoped.

## B1 — lost-reply status contradiction

The V2 record and the initial-review disposition table said the lost-reply arm
returned a client-visible 403. The signed artifact records **503/unknown** with
zero record bytes in all 10 protected trials. The code path returns the backend
503 unchanged; the authorizer fences but does not rewrite the status.

**Disposition:** documentation corrected to 503/unknown. Independent authorizer
closure state was not recorded, so the "authorizer fenced" mechanism is now
described as an inference, not an observation.

## Non-blocking findings recorded after B1

- **N2:** the signed artifact's `cases.F4`/`comparison_limits` do not repeat the
  executor-socket scope; the repo record and `Future Work.md` state it is NOT
  TESTED.
- **N3:** the signed per-arm `classification` string still uses the contract term
  "copied exact-scope leaf replay" for a **minted** family leaf. The top-level
  claim uses "minted"; the exact copied-from-operation leaf is NOT TESTED.
- **N4:** the app-side evidence attempt fails at mutual-TLS handshake
  (`SSLError`), not an HTTP 401/403 producer-authorization decision. The specific
  escalation is NOT TESTED; no recorder authorization verdict was exercised.
- **N5:** app-side backup/artifact access is NOT APPLICABLE because no backup
  service or mount is deployed; the cohort owner restore is local only.
- **N6:** the protected authorized-update native check is receipt/digest level,
  not a host-side decrypt-and-compare; that stronger check is NOT TESTED.
- **N7:** `source_inputs` expanded to 31 files, but the exact `ad07527..HEAD`
  delta output was not committed at this head; the test binds the recorded
  revision and the current tree.
- **N8:** `policy_verdict` is the HTTP status, not an independent OPA verdict; it
  is null in the retained artifact. Correlation IDs are present.
- **N9:** the observed artifact still contains benign `SELECT pg_sleep($1)`
  query prefixes in held-backend corroboration; structural redaction of query
  text is not complete and remains future work.
- **N10:** contract F3's `revocation.post_confirmation_successes` assertion was
  not executed in V2; it is carried by F9/V4.
- **N11:** all 20 retained setups succeeded on attempt 1; the setup-vs-trial
  retry separation is code-reviewed but has no retained negative sample.

## Merge decision

The reviewed head was **not merged**. Documentation corrections, explicit
limitations and final-head evidence are required before the next review.
