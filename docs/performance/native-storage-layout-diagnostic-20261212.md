# Native G16 storage layout comparison

12 December 2026 · Follow-up to [performance decision 0001](adr-0001-protected-request-latency.md).

The comparison isolates one storage-stack change available inside the approved guest. The control writes to a new qcow2 child of the stopped qualification guest. The second arm uses a sparse flat raw file whose initial logical contents were compared to the same stopped image. Both layouts use the same physical NVMe and host ext4 filesystem, virtio disk, direct I/O cache mode, Ubuntu kernel, eight vCPUs and 16 GiB guest memory. The comparison does not measure a different physical drive or bare metal. It also combines flattening the image chain with eliminating qcow2 metadata from the active disk. One fixed measurement order leaves normal time and host scheduling variation in the result.

The two arms use the same product source `3972733` and pinned images, 0.5-CPU authorizer, six original LP-07 routes, deterministic route and variant order, concurrency one and fresh client TLS. Each arm scheduled 100 measured requests per route and variant, with 72 separate first-route and warmup controls. Durability uses `fsync`, `synchronous_commit` and `full_page_writes` in all three PostgreSQL databases. The measured application path keeps live policy, scoped Vault access and committed evidence. A first control setup was invoked as root and was refused by the fixture's non-root guard before a fixture or measured request existed. The signed zero-request result was retained and the corrected setup used a non-root identity with process-scoped access to the owned guest daemon. The original 12,000-request G16 failures remain the acceptance record.

| Guest disk layout | Baseline p95 | Protected p95 | G16 ceiling in this arm | Overhead |
|---|---:|---:|---:|---:|
| Layered qcow2 | 6.483 ms | 28.649 ms | 7.779 ms | 341.9% |
| Flat raw | 7.043 ms | 34.594 ms | 8.452 ms | 391.2% |

All 2,400 measured requests and 144 setup controls returned exact records. The flat-disk comparison left a 26.142 ms gap to its own ceiling. PostgreSQL reported about 6.00 versus 6.18 seconds of cumulative control-database WAL sync time and about 1.58 versus 1.56 seconds on the protected database. These are separate within-arm counters. They include aggregate work across both variants and do not explain individual request tails.

Flattening the guest disk produced no credible G16 headroom in this comparison. Close this storage-layout branch of the investigation. A test on materially different physical storage or compute would require a separate supported platform. G14 retains its own capacity evidence and failed result. Existing thresholds, recovery semantics and human approval remain in force.

Both guests returned to their entry Docker image inventories, had no remaining containers, volumes or nondefault networks, and powered off with the loopback port closed. The qcow2 child passed its offline disk check. The flat raw input was byte-equivalent before boot and its shutdown is recorded separately. [Signed-capture reconciliation](../evidence/native-storage-layout-diagnostic-20261212.json)
