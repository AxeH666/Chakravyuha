# Latency programme — plain-English result

28 October 2026

## What we set out to do

Make the protected data path faster without weakening who can read or change
data, without hiding failed requests, and without pretending a fast denial is a
security pass.

## Where we are

- **Normal reads are fast.** The unprotected comparison path answers in about
  5 ms at the median and 6 ms at the 95th percentile.
- **Protected reads are much slower.** Across 12,000 measured requests at the
  deployed allocation, half finish under 35 ms and 95% under 49 ms. The slowest
  1% exceed 69 ms, and a few reach about 196 ms.
- **That is better than where we started** (earlier protected tails were
  ~118–152 ms), but it is **not** the 20–30 ms goal. The extra ~30 ms is the
  price of the security chain: a fresh policy decision, session/audit commit,
  database preparation and receipt, a short-lived credential check, the business
  call, and Vault decryption, all in sequence.
- **Low and medium load work.** At 10 and 25 requests per second, protected
  requests succeed at 62–78 ms p95. At 50 requests per second the protected path
  collapses: only about 24% succeed, with 429/503 refusals and drops, while the
  unprotected path stays at ~10 ms. The deployed CPU allocation (0.5 CPU for the
  trusted executor) is the practical capacity limit; a 1-CPU option is
  recommended for planning but has not been adopted.

## What is genuinely proven

- 12,000/12,000 measured requests succeeded with exact responses; no failures
  were hidden.
- The LP-04 security evidence applies unchanged to this product code: copied
  tokens replay only within their accepted 30-second window, all 100/100
  in-flight revocations closed with independent verification, 100/100
  post-closure attempts were denied, and 100/100 tampered ciphertexts were
  rejected.
- Every refusal and every slow request is retained in the private capture.

## What is not proven

- The 20–30 ms target and the G16 overhead target: **FAIL**.
- 50 requests per second on the protected path: **not serviceable** at this
  allocation.
- Full acceptance remains **incomplete**. Two v1.2 adoption items stay open:
  backup/restore inventory closure and a matched one-use-versus-reuse
  full-request measurement. Standard-Linux and independent evidence storage are
  still unavailable.
- The 1-CPU capacity option needs the recorded regression and qualification work
  before it can become the product setting.

## Bottom line

The programme produced real, measured improvements and a working, reproducible
security path, but it did **not** reach the speed target or full acceptance.
The honest decision is to keep the current allocation, document 10/25 requests
per second as serviceable, treat 50 requests per second as beyond capacity, and
continue the open acceptance items rather than claim a pass.
