# Ubuntu operating capacity and protected latency

**G14 and G16 both failed.** The December 13 review checked the December 12
measurements against the [locked acceptance contract](../../contracts/acceptance-v1.json).
The results belong to the source revisions in the records below. The review
recalculated completion and latency from the retained summaries. It did not
run a new benchmark on the merged release.

## G14 requires at least 99% legitimate completion

Each row covers 60 seconds per workload. Counts use all scheduled attempts,
including dropped and refused requests. All corresponding baselines completed.
The guest ran Ubuntu 24.04.5 with eight virtual CPUs and 16 GiB of memory.
The CPU column describes the authorizer allocation.

| Authorizer CPU | Requests per second | Contended completions | Independent completions |
|---|---:|---:|---:|
| 0.5 | 10 | 600/600 (100%) | 600/600 (100%) |
| 0.5 | 20, first run | 1,200/1,200 (100%) | 1,196/1,200 (99.67%) |
| 0.5 | 20, reversed order | 1,196/1,200 (99.67%) | 1,200/1,200 (100%) |
| 0.5 | 25 | 1,493/1,500 (99.53%) | **1,462/1,500 (97.47%)** |
| 1.0 | 25 | 1,500/1,500 (100%) | 1,492/1,500 (99.47%) |
| 1.0 | 50 | **2,955/3,000 (98.50%)** | **2,924/3,000 (97.47%)** |

At the default allocation, 20 requests per second was the highest tested
rate that met the threshold in both workloads in every observed block.
The two 20/s runs were supplemental. They leave the original 10/25/50
protocol intact. The separate one-CPU diagnostic still missed the target
at 50/s. The two allocations were measured on different revisions.

[Default and supplemental runs](../evidence/native-operating-capacity-20261212.json) ·
[One-CPU diagnostic and LP-07 replay](../evidence/native-g14-g16-root-cause-20261212.json)

## G16 limits p95 overhead to 20%

The replay at `eafb3d9` returned all 12,000 expected results, split evenly
between the protected and baseline paths. Baseline p95 was 5.570 ms. The
20% allowance put the ceiling at 6.684 ms. Protected p95 was 30.754 ms,
or 452.15% above baseline. The calculation used the unrounded times in
the [replay record](../evidence/native-g14-g16-root-cause-20261212.json).

A [smaller disk comparison](native-storage-layout-diagnostic-20261212.md)
missed both matched ceilings on the same physical drive. A materially
different supported system would allow a separate hardware comparison.
The [latency decision](adr-0001-protected-request-latency.md) records the
design options and the evidence needed before changing the request path.
The current defaults, durability guarantees and release criteria remain in force.
