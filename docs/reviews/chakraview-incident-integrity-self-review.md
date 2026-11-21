# ChakraView incident and proof integrity — self-review

**Author:** implementation agent (self-review; not independent review).
**Date:** 21 November 2026. **Branch:** `feature/chakraview-incident-integrity`.
**Base:** `main` at `e9cdb25` (post-PR-108 ledger).
**Source head reviewed:** `5916fe5` (commits `930ed53`, `c952013`, `7f1583b`, `1791e86`, `5916fe5`).
The later documentation/evidence commit is packaging-only. Independent review
of the final pushed head is recorded separately.

## Scope

Post-Package-6 remediation component 2: ChakraView incident and proof
integrity. Coverage: AUD-16, UI-RES-01 through UI-RES-07, PR99 R3/R4.

## Change summary

- `chakravyuh/radar_demo.py`: `RadarServer` accepts extra incidents and
  renders each with its own proof record. A bound proof receives the selected
  incident ID and a SHA-256 of the record bytes. The remote outcome is used
  only when both bind to the selected view; otherwise it stays unknown.
- `chakravyuh/radar_probe.py`: adds a served multi-incident switch case with a
  delayed primary response, a failed incident, a partial/unknown-provenance
  incident, a missing incident and a live freshness-expiry/recovery incident.
  Updates proof-card assertions to packaged/unsigned-selection state.
- `web/app.js`: clears `view`, actions, radar selection/head, route state and
  reset/approval state before an incident change; renders the cleared state
  immediately; discards delayed prior-incident responses via the existing
  refresh epoch; clears selection and head on refresh failure. Proof panel
  requires the record to be bound to the selected incident and labels cards
  packaged/unsigned. Exports capture the incident before the request and use
  it for both URL and filename. The remote outcome is labeled packaged and
  requires a 64-hex record identity.
- `web/app.css`: wraps long proof-record identities on narrow screens.
- `tests/test_radar_demo.py`: asserts remote outcomes are ignored for a record
  bound to another incident or lacking a valid 64-hex identity.

## Verification performed

- Focused modules `test_radar_demo`, `test_operator`, `test_threat_radar`,
  `test_dashboard`: **61 tests OK**.
- Full suite at `5916fe5`: **1,049 tests, zero failures**.
- Served policy `review_only` at `5916fe5`: PASS, **42 browser checks / 40
  native checks / 9 events**, Chromium 156.0.8078.4, `source_dirty: false`,
  zero owned resources.
- Served model `containment` at `5916fe5`: PASS, **39 browser checks / 35
  native checks / 8 events**, same browser, clean source, zero owned
  resources.
- Served cases include exact event order, no unrecorded fresh facts, stale
  mid-run expiry, replay label, tamper clearing, recovery, failed incident,
  selected-incident switch, delayed previous-incident response, partial
  verification with unknown trigger provenance, missing incident, live
  freshness expiry/recovery, packaged proof binding, read-only viewer and
  escaped untrusted text.
- Private served checks independently exercised the same switch/partial/
  missing/live cases before the full probe.

## Failed attempts retained

1. The first served policy probe at `930ed53` failed `mobile_no_horizontal_overflow`
   after the proof digest note. The failed report is retained; `.note`,
   `.proof-card` and proof-card small text now use `overflow-wrap:anywhere`,
   and the probe passed.
2. A policy probe passed at `c952013` (39 browser / 40 native / 9 events) and a
   model probe passed at `c952013` (36 / 35 / 8); both are retained as prior
   sources after the live-recovery check was added.
3. A served policy probe at `1791e86` failed the remote-binding check because
   the comparison was lowercase while the stylesheet renders the package pill
   uppercase. The failed report is retained; the comparison was lowercased
   and both modes reran. No native safety failure, unauthorized effect or false
   green was observed.

## Risks and limitations accepted

- The proof index is unsigned selection metadata. The record digest and
  selected-incident binding identify the selection but do not authenticate the
  index or its source reports. Cards are labeled packaged, not current signed
  incident claims.
- UI-RES-05's full per-layer L*-04 field checklist remains deferred to
  remediation component 6; missing fields are not individually rendered.
- Live freshness recovery is exercised with a signed blocked foothold event,
  not a verified containment success. The replay switch proves only
  matching-incident verified restoration.
- Runtime DRONA remained offline with zero provider calls; live provider is
  NOT TESTED.
- One host, one fixture set and one browser version. G14/G16, standard-Linux,
  independent custody, frozen acceptance, recording and public release remain
  separate gates.

## Self-review checks

- No secret, token, credential or private evidence path added to tracked
  source, docs or evidence.
- The viewer remains read-only; no enforcement, approval, revocation or broker
  authority is reachable from the UI.
- Delayed prior-incident responses cannot set the selected incident state;
  proof/remote outcomes are bound to the selected incident.
- Missing, partial, failed, stale, tampered, disconnected and switched states
  remain unknown/not verified; no prior success is relabeled.
- Untrusted proof text is escaped and rendered as text.
- Owned cleanup verified after every native probe; unrelated Docker workloads
  were not touched.
