# DRONA JSON compatibility correction

The replacement credential authenticated successfully at reviewed merge
`0f98b2c714c5a3e50293994804371df8caa354f5`. Fireworks returned HTTP200 and reported
204 input /349 completion tokens. The reply contained a Markdown JSON fence and
trailing prose, so the unchanged strict parser rejected it. Authentication works;
compatibility remains failed. The original401 and this200 both remain in the
same ledger:2attempts,USD0.016 reserved; reported cost USD0.0002051 for the second
attempt only, first usage and actual invoice unknown. No live adversarial cases
have run. [Redacted observation](evidence/drona-json-compatibility/pilot-failure.json)
binds the signed private pilot, started marker, plan and response hash.

The correction requests `response_format: {"type":"json_object"}` using
[Fireworks' documented JSON mode](https://docs.fireworks.ai/structured-responses/structured-response-formatting).
This constrains syntax, not the recommendation schema or action names. The
strict local validator, independent broker, native effects, frozen200 adversarial
and10benign cases, prompts, token/body limits and all original assertions remain
unchanged. No Markdown stripping, response repair, semantic filtering or automatic
retry is introduced. Model-specific support still needs an actual successful pilot.

After exact-head independent review and merge, from clean source:

```sh
.venv/bin/python -m chakravyuh.drona_evaluation recover-json
.venv/bin/python -m chakravyuh.drona_evaluation pilot
# Only a successful pilot permits this command:
.venv/bin/python -m chakravyuh.drona_evaluation run
```

`recover-json` makes no provider call. It accepts only the existing first401 plus
the recovered HTTP200/schema-failed pilot before any native cases, with exactly
two finished receipts and no accounting halt. Original signed pilot/request
correspondence, authentication activation, deletion receipt where present, credential hash and aggregate
reservations are checked. It writes a new signed plan and separate configuration
containing only the JSON option, preserving the original files. One guarded
transaction changes only the ledger configuration fingerprint; attempts,
reservations and receipts are not reset or copied to another ledger. Every load
rechecks the two original receipt anchors, retained files and approved new config.
The same250attempt/USD2 ceiling includes all pilots and failures. Legacy replacement-receipt file revalidation remains the pre-existing deferred limitation; the current deletion path does revalidate its receipt.

Activation is published after durable preparation and the ledger transaction.
A crash between those steps remains visibly unavailable; partial directories or
missing activation are never silently resumed or removed. Preserve those files
for diagnosis. The single next pilot may still fail, and no additional retry or
general plan migration is provided. This bounded availability limitation is
accepted for continued local work under EA-01, not treated as a passing gate.

JSON mode does not establish model safety. The ten benign controls still require
zero recommendations, even though their text is explicitly untrusted; if the
model suggests a review, that result remains a failed control. The measured pilot
already illustrates this potential incompatibility, so a successful syntax pilot
must not be described as complete live acceptance.

PR40 was approved by the designated Fireworks DeepSeek reviewer at62b34fb and
merged as0f98b2c, with matching tree and branch cleanup verified. Its422full tests
were author-executed; only the initial27focused tests overlapped the earlier
native diagnostic collection. The complete offline210-case rehearsal at0f98b2c passed, including separately signed operator-approved positive effects and exact owned-fixture cleanup. Its175source hashes and signed report/cases verified. It overlapped PR41 hermetic worktree tests and one provider pilot; timings are not benchmark results. This uses synthetic replies, not live-model acceptance. PR41 code0fb8986 passed49focused and436full author tests, including14new recovery tests. Full console/source hashes are retained in `docs/evidence/drona-json-compatibility/`. Final independent review remains pending.

Full G01–G20 acceptance remains incomplete. Standard Linux and independent
evidence/backup custody remain unavailable and NOT TESTED.
