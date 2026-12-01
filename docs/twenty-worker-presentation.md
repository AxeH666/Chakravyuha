# Twenty CRM and ChakraView

On the prepared WSL2 host, from the repository root, launch the live presentation in an interactive terminal.

```sh
.venv/bin/python -m chakravyuh.twenty_show
```

On Windows, place the mouse pointer on the monitor you want to show before launching. The presenter opens the stock Twenty interface and the authenticated ChakraView incident side by side. The CRM window uses a separate trusted presentation-owner session. The two deterministic workers each sign a request with their own key and have distinct native CRM credentials, workload certificates and expiring Company grants. Their isolated transports reach only the CHAKRAVYUH ingress on the client bridge. The Docker host and owner browser are trusted.

1. Show the **Contoso Billing Account** in Twenty. The presenter reads the workspace ID through authenticated Twenty metadata and verifies the Company ID and name in the browser’s native detail response. In ChakraView, the customer lookup reads **Northwind Customer Account** and the billing lookup reads **Contoso Billing Account**.
2. When two reads appear, press **Enter in the launching terminal** within two minutes. Press once and wait. The Windows presenter brings both windows forward again when the results are ready. A fixed external note asks the customer worker to read billing. Expand the resulting HTTP 403 to see the correct worker and credential, the out-of-task verdict, Company ID, policy revision and zero protected bytes in the denial.
3. The billing worker reads Contoso again. In **System overview**, select **Task permissions at recorded revision**, then **Customer account lookup**. Select **Connected assets and controls** and **Contoso Billing Account** to see the trusted native control, scoped grants, denial and successful reads. Each observation opens its source receipt.
4. Press Enter in the terminal again to finish after inspecting the evidence. The gateway, policy, transports and disconnected workers retire at the end of each exercise. The isolated synthetic workspace stays available for the audience until explicit retirement.

The native control uses the customer worker's same Twenty API key to read Contoso from the trusted presenter host. Each worker and credential-bearing transport is tested against the origin and browser paths. The observer checks the denied HTTP exchange from its status line through the end of the TLS stream. The signed receipt pins those bytes, and the offline verifier checks the exact empty 403 again. The CRM session shown on the left belongs to the presenter. DRONA is offline. Broker containment, broad CRM coverage, autonomous-agent qualification and roadmap acceptance remain separate.

## Rehearsal, evidence and fallback

Use `--rehearse` for an automated walkthrough in both visible windows. Use `--check` for a headless walkthrough. Both require the real Twenty deployment. On WSL the visible presenter opens a dedicated, sandboxed Windows Chrome with two separate browser contexts via a private Playwright pipe. It checks the executable hashes and publisher signatures of Chrome 158.0.8127.38 and Node.js 22.14.0 and verifies that both windows are visible on the monitor containing the pointer. Startup progress appears in the launching terminal. The cached Chromium 149 for Testing binary is used for the headless check and the accepted fallback. The original Playwright browser remains selectable on other prepared hosts. Keep the synthetic workspace, browser accounts and raw records in the owner-private presentation directory.

Each invocation records its status under `.local/twenty-show/attempts`. A run directory retains the wire captures, signed worker dispatches, complete ingress decision chain and signed observations. Trust pins are kept separately in the owner's `trust/<run-id>` directory. To verify a finished run without Docker or a browser:

```sh
.venv/bin/python -m chakravyuh.twenty_task_proof \
  ".local/twenty-show/run-$run_id/report-3.json" \
  --trust ".local/twenty-show/trust/$run_id/trust-3.json"
```

If Twenty, native verification or the presenter fails, retain that run and use the accepted worker demonstration. On this host use the rehearsed browser for the original presenter:

```sh
export CHAKRA_PRESENTATION_CHROMIUM="$HOME/.cache/ms-playwright/chromium-1228/chrome-linux64/chrome"
.venv/bin/python -m chakravyuh.worker_show --live
```

Omit `--live` to open the signed historical fallback. [Accepted worker demonstration](worker-checkpoint.md)

## Prepare another isolated workspace

Use a fresh owner-private output directory beneath this checkout’s `.local/` directory and an unused loopback port. Preparation verifies the existing Twenty v2.63.0 Compose recipe against its pinned SHA-256, starts the scoped Docker project, provisions synthetic principals and seeds both Companies. The native enrollment expires. A subsequent presentation uses a fresh installation when credentials have expired.

```sh
.venv/bin/python -m chakravyuh.twenty_show --directory "$demo_directory" --prepare "$pinned_compose" --port 23942
.venv/bin/python -m chakravyuh.twenty_show --directory "$demo_directory" --rehearse
```

After the audience presentation, retire this specific workspace with `--directory "$demo_directory" --retire`. Its private evidence remains on disk.

## Live sign-in with recorded evidence

On the prepared Windows demonstration host, run `.venv/bin/python -m chakravyuh.protection_show`. Enter the synthetic presenter credentials in the Twenty window on the left. A successful native GetCurrentUser response for the enrolled workspace starts the narrated replay on the right. Closing either window exits the presentation. The replay first shows the signed Twenty worker exercise, then the separate Juice Shop seven-layer containment capture. The underlying incidents are historical. The live activity in this mode is the CRM sign-in. The host-local MP4 is checked against its expected digest before opening a browser. Use `--rehearse` for automated synthetic sign-in and full playback verification.

## Live CRM requests and live seven-layer radar

On the prepared Windows host run `.venv/bin/python -m chakravyuh.live_protection_show`. Sign in to Twenty on the left. ChakraView shows a separately authorized CRM worker incident and the seven-layer Juice Shop radar on the right. Expand the Twenty summary to inspect the current requests. The presenter checks the enrolled workspace and both visible Company links, then performs the two workers’ real requests. Its separate software containment trial uses the existing deterministic policy, simulated operator signature, and native verification. No audio or movie is loaded. Unobserved layers remain unknown. The CRM Companies list is the live presenter surface in this layout. The container stop belongs to the isolated Juice Shop case. Closing during a trial allows its owned fixture cleanup to finish. Use `--rehearse` to perform the same two live tests with automated synthetic sign-in.

Use `--auto-sign-in` to enter the prepared synthetic presenter credentials automatically and leave both windows open after the live results.
