"""Present authenticated worker activity, scoped software captures and the historical OPPO record."""

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import select
import sys
import tempfile
import threading
import time

from playwright.sync_api import expect

from chakravyuh import demo_native, runtime, system_replay
from chakravyuh.demo_relations import from_software, from_worker, phone_history, retained_cycle
from chakravyuh.evidence import canonical


class ShowRecord:
    """Server-owned immutable snapshots. No client supplies a run, source, grant or action."""

    def __init__(self, incident_id, title, mode):
        self.id = self.system_id = incident_id
        self.system_label = title
        self.system_owner = b"local-demonstration-catalogue"
        self.registration_revisions = {}
        self.scope_ids = {"worker-show/" + self.id}
        self._snapshot = canonical({"mode": mode, "relationships": None, "evidence": None})

    def publish(self, mode, graph=None, evidence=None):
        self._snapshot = canonical(
            dict(mode=mode, relationships=graph.snapshot() if graph else None, evidence=evidence)
        )

    def view(self):
        snapshot = json.loads(self._snapshot)
        graph = snapshot["relationships"]
        timeline = graph["timeline"] if graph else []
        return dict(
            incident_id=self.id,
            display_system_id=self.system_id,
            demo_profile=True,
            mode=snapshot["mode"],
            relationships=graph,
            worlds=[],
            observed_at_ns=(timeline[-1]["observed_ns"] if timeline else None),
        )

    def __call__(self):
        state = json.loads(self._snapshot)
        if state["evidence"] is None:
            raise ValueError("no exportable evidence")
        return {"value": {"incident_id": self.id, "mode": state["mode"], "evidence": state["evidence"]}}


def catalogue():
    archive, trust = retained_cycle(2)
    workers = from_worker(archive, trust)
    prior = ShowRecord(workers.scope["incident"], "Worker API · verified rehearsal", "WORKER_REPLAY")
    prior.publish("WORKER_REPLAY", workers, archive)
    phone = phone_history()
    oppo = ShowRecord(phone.scope["incident"], "Physical OPPO · historical file test", "PHONE_HISTORY")
    # This is a pinned historical receipt incorporating an owner screen observation.
    # Its source is distinct from the signed Docker and worker exports.
    oppo.publish("PHONE_HISTORY", phone, phone.snapshot())
    incidents = [system_replay.Incident(r.id, r, view=r.view) for r in (prior, oppo)]
    for incident in system_replay.load_incidents():
        graph = from_software(incident.report)

        def view(base=incident.view, snapshot=graph.snapshot()):
            return {**base(), "relationships": snapshot}

        incidents.append(replace(incident, view=view))
    return incidents


def show(check=False, live=False):
    os.umask(0o077)
    base = runtime.ROOT / ".local"
    base.mkdir(mode=0o700, exist_ok=True)
    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(base / "playwright-browsers"))
    incidents = catalogue()
    prior, phone = incidents[:2]
    activity = ShowRecord(secrets.token_hex(16), "Worker API · current run", "WORKER_WAITING")
    trigger, closing = threading.Event(), threading.Event()
    errors = []
    output = base / ("worker-show-" + activity.id)
    if live:
        incidents.insert(0, system_replay.Incident(activity.id, activity, view=activity.view))

    def before_note():
        print(
            "Both permitted reads verified. Press Enter in this terminal to deliver the scripted billing note.",
            flush=True,
        )
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and not closing.is_set():
            if check:
                if trigger.wait(0.15):
                    return
            elif select.select([sys.stdin], [], [], 0.15)[0]:
                if sys.stdin.readline():
                    return
                break
        raise RuntimeError("note delivery cancelled or timed out")

    def progress(count, report, trust):
        if closing.is_set():
            raise RuntimeError("presentation closed")
        graph = from_worker(report, trust, observed_slots=count)
        activity.publish("WORKER_OBSERVATION", graph, report)

    def run():
        try:
            report, trust = demo_native.run_cycle(
                output, demo_native.build_image(), progress=progress, before_note=before_note
            )
            activity.publish("WORKER_COMPLETE", from_worker(report, trust), report)
            print("Native run verified and owned fixture removed.", flush=True)
        except Exception as error:
            errors.append(type(error).__name__)
            activity.publish("WORKER_FAILED")
            print(
                "Native run failed. Select the verified rehearsal for the fallback. Attempt directory:",
                output,
                flush=True,
            )

    def walkthrough(page):
        page.locator("#system").select_option(activity.id if live else prior.id)
        expect(page.locator("#mode-banner")).to_have_attribute(
            "data-mode", "WORKER_WAITING" if live else "WORKER_REPLAY"
        )
        thread = threading.Thread(target=run) if live else None
        if thread:
            thread.start()
        try:
            if not check:
                print(
                    "ChakraView is open. Select Incident investigation for requests. Close the window to finish.",
                    flush=True,
                )
                page.wait_for_event("close", timeout=0)
                return
            page.locator('a[data-screen="investigation"]').click()
            if live:
                expect(page.locator("[data-slot]")).to_have_count(2, timeout=240000)
                trigger.set()
                expect(page.locator("#mode-banner")).to_have_attribute(
                    "data-mode", "WORKER_COMPLETE", timeout=150000
                )
            expect(page.locator("[data-slot]")).to_have_count(6)
            expect(page.locator('[data-slot="2"]')).to_contain_text("HTTP 403")
            expect(page.locator('[data-slot="3"]')).to_contain_text("HTTP 200")
            page.locator('[data-slot="2"] summary').click()
            expect(page.locator('[data-slot="2"] pre')).to_contain_text('"protected_bytes_in_denial": 0')
            page.locator('a[data-screen="overview"]').click()
            page.get_by_label("Relationship query").select_option("permissions")
            page.get_by_label("Asset or task").select_option("customer-lookup")
            expect(page.locator("#relationship-results")).to_contain_text("customer_a")
            page.get_by_label("Relationship query").select_option("neighbors")
            page.get_by_label("Asset or task").select_option("billing_b")
            expect(page.locator("#relationship-results")).to_contain_text("denied read")
            page.locator("#system").select_option(phone.id)
            expect(page.locator("#mode-banner")).to_have_attribute("data-mode", "PHONE_HISTORY")
            expect(page.locator("main")).to_contain_text("Architectural preview")
            expect(page.locator("[data-slot]")).to_have_count(0)
            for item in incidents:
                if item.report.system_label in ("Twenty CRM", "Paperless-ngx"):
                    page.locator("#system").select_option(item.report.system_id)
                    expect(page.locator("#mode-banner")).to_have_attribute("data-mode", "HISTORICAL_REPLAY")
                    expect(page.locator("main")).to_contain_text("Recorded security outcomes")
            page.locator("#system").select_option(prior.id)
            expect(page.locator("#mode-banner")).to_have_attribute("data-mode", "WORKER_REPLAY")
            print(
                "Rehearsal verified worker evidence, relationship queries, OPPO scope and both signed application captures.",
                flush=True,
            )
        finally:
            closing.set()
            if thread:
                thread.join()
            if errors:
                raise RuntimeError("native rehearsal failed")

    record = dict(
        source=runtime.run("git", "rev-parse", "HEAD"),
        live=live,
        headless_check=check,
        presentation_id=activity.id,
        result="INCOMPLETE",
    )
    receipt = base / ("worker-presentation-" + activity.id + ".json")
    demo_native.write(receipt, record)
    try:
        with tempfile.TemporaryDirectory(prefix="worker-viewer-", dir=base) as temp:
            system_replay.present(Path(temp), incidents, check=check, walkthrough=walkthrough)
        record["result"] = "REHEARSED" if check else "WINDOW_CLOSED"
    except BaseException as error:
        record.update(result="FAIL", error=type(error).__name__)
        raise
    finally:
        if live:
            record.update(native_directory=output.name, native_errors=errors)
        demo_native.write(receipt, record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--live",
        action="store_true",
        help="use a fresh isolated fixture and deliver the note from the terminal",
    )
    parser.add_argument(
        "--check", action="store_true", help="headless presenter rehearsal; delivers the same fixed note"
    )
    args = parser.parse_args()
    show(args.check, args.live)


if __name__ == "__main__":
    main()
