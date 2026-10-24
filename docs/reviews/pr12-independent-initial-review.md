# Independent PR12 initial review — REQUEST CHANGES

Reviewer: separate agent `/root/review_pr03`. Exact reviewed head:
`254b1d5639576e6a32714132e7895b45eaae55e7`, base
`39eb59f4ed015925d9890a27132b9aa17e1dab9c`. No merge approval was given.

**R12-01 — blocking evidence defect.** The guard-exit network denial lacked a
contemporaneous reachable positive control; its earlier sink expired after 240s.
The reviewer first proved the sink reachable, then actually stopped that exact
sink and killed the exact guard. The old candidate denial predicate still
accepted the failed connection while the unguarded positive failed. This proves
an evidence defect, not an enforcement bypass. Require immediate positives around
the denial and a regression proving a dead listener cannot produce PASS.

Independent observations at that head: 114 unit tests and the existing 108-check
native suite passed their coded assertions. All 78 source hashes, 12 signatures
and actual journal/checkpoint correspondence verified. The 108 result does not
resolve R12-01. Additional real sibling-CID rejection, source-port and IPv4-mapped
IPv6 tests passed with reachable positives and native deny counters. Two earlier
reviewer probe failures were EADDRINUSE before traffic, not firewall bypasses;
both failed reports are retained. Quarantine measured 6,594.037 ms, not a passing
latency gate. All owned containers/networks were removed; tracked tree unchanged.

Reports are retained under `docs/evidence/pr12-independent-initial-*` and
`pr12-independent-port-bind-diagnostic.json`. Source freeze was released for the
correction; remaining suites are paused until self-validation and a new pushed
head. A separate re-review must explicitly close R12-01 before merge.
