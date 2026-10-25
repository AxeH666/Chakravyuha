# Component 21 self-review

Author review is not independent approval. Review scope: component 21 branch
against main, before designated DeepSeek review of the pushed final head.

- HTTP serves exactly three static assets with same-origin CSP and no incident
  data. API bearer role/incident gates remain server-side. UI tokens stay in
  memory and password fields clear after submission; no cookies/browser storage.
- Backend read projections verify signed sources, preserve missing-source
  UNKNOWN and historical labels, and expose only finite owner-selected metadata.
  Whole source domains/keys and broker keys cannot cross registered incidents.
- Approval dialog displays the registered digest-bound intent. Browser never
  generates an operator signature, chooses a native target, or marks success.
  Both containment labels require the broker's verified native outcome.
- All evidence/model text uses textContent. No innerHTML, eval, external script,
  CDN, image beacon, shell or arbitrary target endpoint exists. Refresh results
  from an earlier login/incident generation are discarded after disconnect.
- Seven-ring native SVG has one geometric center and separate Vault. Route
  revision changes drive motion; reduced motion retains states and evidence.
- The private demo retains existing native boundaries and exact owned cleanup.
  Browser P-256 TLS certificate is separate from internal Ed25519 credentials
  and evidence keys. TLS minimum remains 1.3. Browser fixtures pin only their
  own leaf SPKI; they do not alter global trust or use cleartext HTTP.
- Retained failed runs include setup-directory ordering, initial Chromium TLS
  incompatibility, an unattributed Compose/Vault startup failure and a probe
  navigation timing error. Do not relabel any as passing. Tests/evidence ledger
  records exact hashes and source changes.
- Explicit unfinished integration: runner launch, pressure/network/complete
  Vault sources, all-layer live DRONA, whole-response disclosure measurements,
  sustained read capacity, renewed-family registration, native Linux and
  independent custody. EA-01 continuation is not full product acceptance.

Known-secret scans include native fixture bootstrap/operator/business tokens,
private notes and private-key markers before evidence is published. Browser
trace ZIPs stay private because they contain authenticated request headers.
