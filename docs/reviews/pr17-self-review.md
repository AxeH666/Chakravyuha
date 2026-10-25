# PR17 self-review

Author review, not independent approval. Base `09b20ce`; implementation
`1c3961e`. The final pushed head must receive designated DeepSeek review.

- Closed proposal schema and owner-registered targets prevent arbitrary tools,
  family/instance substitution and attribution of a reused token to an unknown
  principal. Both initial and stored evidence signatures/digests are verified.
- Policy, approval expiry and native principal/family/epoch state are checked
  again before dispatch. The expected epoch is enforced under the registry's
  native family lock. Caller-provided request IDs and approval authority are
  not accepted.
- Claim/execution/verification states are durable. Duplicate requests do not
  repeat an effect; a lost reply, process restart or failed verification stays
  unresolved until independent native observations support reconciliation.
- API denial alone is insufficient: the verifier checks native registry state,
  database capabilities and actual Vault accessor lookups with positive controls.
  Runtime requests remain pending; neither decapitation outcome is fabricated.
- Treasury fixes cover HTTPException, consistent bearer parsing and signed
  time/epoch context. Hermetic tests explicitly use fault doubles and do not
  establish acceptance. Their initial fixture setup incorrectly used a temp
  directory outside the allowed private root and omitted the required router
  checkpoint; both fixtures were corrected without weakening either control.
- The final 187-test unit suite passes. The first exploratory native run passed
  31 checks and 500/500 exact benign reads, with verified cleanup; it was run
  from uncommitted evolving source and used an injected unknown-verifier result.
  It is retained privately and is not final-source evidence. The final run uses
  a real stopped/recovered Vault at committed `1c3961e`: 33 checks passed,
  500/500 exact benign reads, 1018 signed journal records, verified cleanup.
  Treasury (46 checks) and session-pressure (44 checks) regressions passed,
  with unchanged source fingerprints and verified cleanup. Full redacted
  reports are losslessly compressed under `docs/evidence/pr17-*.json.gz`;
  `pr17-broker-summary.json` records hashes and every named check.

Known boundaries: trusted local controller API (network facade in PR20), local
custody/finite journal capacity, no runtime execution yet, one diagnostic
revocation rather than the locked 100-trial cohort, incomplete full benign
scenario/false-decapitation measurements, and no live-provider/native-Linux
claim. FW-18/FW-19 and the retained availability/latency failures remain open.
