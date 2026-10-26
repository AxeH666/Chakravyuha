# Why CHAKRAVYUH takes longer — CEO explanation

**We now have evidence that the delay comes mainly from the way each protected operation is authorized, recorded and closed. The encryption calculation itself is quick. No optimization has been implemented.**

Think of reading a customer record as borrowing a document from a secure archive. CHAKRAVYUH checks your current permission at the entrance, checks again where the document is handled, creates a ticket valid for one particular action, records the ticket, obtains the document, verifies what actually happened, and proves that the ticket can no longer be used. Several records must be safely stored before you receive the answer, so a crash cannot make the system forget who still has access.

That work is real security, but the current implementation performs many steps one after another.

## What we measured

Two runs without detailed tracing gave protected p95 response times of **170–190 milliseconds**, compared with roughly **10 milliseconds** for the ordinary baseline. “p95” means 95% of measured requests finished within that time. Each run measured 240 protected requests and 240 baseline requests at one request at a time. Both also tested higher concurrency.

These are smaller diagnostic runs. The earlier, larger qualification still records **152.273 ms protected versus 8.785 ms baseline**, and its 20% overhead requirement still **fails**.

In one instrumented run, the average protected request took 131 ms. Its time was divided without counting the same wait twice:

| Work | Approximate average time |
|---|---:|
| Create, use and verify closure of the Vault ticket | 55 ms |
| Authorizer database calls and committed records | 36 ms |
| Calls to the permission-rule service | 15 ms |
| Connections, business work and other processing | 25 ms |

Inside Vault, the actual encryption/decryption backend averaged about **0.07 ms**. Most of the larger Vault wait concerns credentials, storage and safe completion. Likewise, the permission rules evaluate quickly; contacting that service costs much more than evaluating its rules.

The database receives 18–19 commit calls from the authorizer for an ordinary read/update, plus the business transaction. One final guard commit occurs after output. A commit is the point at which the program asks the database to finish a transaction; it is not necessarily a separate physical disk flush every time. Native observations nevertheless confirm that waiting for durable log writes is a significant part of the path.

## What happens when several requests arrive

At four simultaneous requests, the authorizer spends time waiting for admission capacity and for its CPU allowance. This happened even without detailed tracing. Instrumentation also adds load, so the detailed measurements are not treated as exact production timings.

The Pressure Shield deliberately allows only two concurrent requests per principal. A test sending four requests from the same principal therefore generated many 429 refusals. A refusal can be quick, but it is not a faster successful operation. We kept those failures in the results.

Restarting a container also does not immediately make the complete request path ready. An early cold test received 12 baseline 503 responses. A separate test that checked listeners and allowed recovery completed all 24 first/second requests successfully. The earlier failures remain recorded; the exact original recovery mechanism is still uncertain.

## What this means for the 20% target

With the historical baseline, the target allows about **10.5 ms** for the entire protected request. The current protected p95 is152 ms. That requires roughly a **93% reduction**.

Faster connections may help. They cannot, by themselves, remove the majority of the present work. Changing the credential and durable-record protocol could offer larger gains, but it could also allow stolen credentials to remain useful, lose evidence during a crash, or announce containment before access is actually closed.

We should compare designs against those failure cases before choosing one. We cannot yet promise that a different design will meet 20% while retaining every security guarantee.

## What is known and what remains uncertain

**CONFIRMED:** credential lifecycle, repeated database transactions and connection overhead are substantial costs. Concurrency introduces queues and CPU quota throttling. Vault connection reuse already works.

**HYPOTHESIS:** reducing unnecessary protocol round trips or transaction boundaries could help while preserving the same guarantees. No such change has been implemented or validated.

**UNKNOWN:** the exact WSL2/Docker Desktop penalty, a dependable tracing-overhead correction, and the speed of any proposed redesign. We did not have a separate standard-Linux host. We will not attribute all the delay to the laptop environment without that comparison.

The investigation retained 8,260 client observations and all failures. Native fixtures were cleaned up. There were no production-code changes, paid calls, PRs or acceptance-threshold changes. The next step is evidence review and architecture comparison—not automatic implementation.

Detailed measurements, raw evidence references, candidate risks and proposed experiments are in the [technical report](latency-investigation-2026-10-26.md) and [research record](research-and-options.md).
