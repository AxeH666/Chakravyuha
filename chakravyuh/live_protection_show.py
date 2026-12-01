"""Show the actual Twenty workspace and the live seven-layer containment radar side by side."""

import argparse
from fcntl import LOCK_EX, LOCK_NB, flock
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
from urllib.parse import urljoin, urlsplit

from playwright.sync_api import expect

from chakravyuh import exhibition_thirdparty, system_replay
from chakravyuh.backup_store import replace_private
from chakravyuh.evidence import canonical
from chakravyuh.demo_proof import require
from chakravyuh.operator_api import Incident
from chakravyuh.protection_show import workspace_response
from chakravyuh.radar_demo import _outcomes
from chakravyuh.threat_radar import RadarJournal
from chakravyuh.worker_show import ShowRecord
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_business_permissions import browser_login, browser_page
from tools.twenty_task_lab import exercise, inspected_origin
from tools.twenty_windows_desktop import place


def sign_in(crm, dashboard, directory, origin, prepared, automatic, rehearse):
    confirmed = False

    def observe(reply):
        nonlocal confirmed
        if not confirmed and workspace_response(reply, origin, prepared['workspace']):
            confirmed = True

    crm.on('response', observe)
    try:
        if automatic:
            browser_login(crm, origin, private_json(directory / 'fixture/accounts.json')['owner'])
        else:
            crm.goto(origin, wait_until='domcontentloaded')
        print('Waiting for Twenty to confirm the presenter workspace.' if automatic else
              'Twenty CRM and the seven-layer dashboard are open. Sign in on the left.', flush=True)
        deadline = time.monotonic() + 600
        while not confirmed:
            if dashboard.is_closed() or crm.is_closed():
                require(not rehearse, 'rehearsal closed before workspace sign-in')
                return False
            require(time.monotonic() < deadline, 'no authenticated workspace signal')
            crm.wait_for_timeout(150)
    finally:
        crm.remove_listener('response', observe)
    crm.goto(origin + '/objects/companies', wait_until='domcontentloaded')
    for company in prepared['companies'].values():
        link = crm.get_by_role('link', name=company['name'], exact=True)
        expect(link).to_be_visible(timeout=25000)
        target = urlsplit(urljoin(origin + '/', link.get_attribute('href') or ''))
        expected = urlsplit(origin)
        require((target.scheme, target.netloc) == (expected.scheme, expected.netloc)
                and target.path == '/object/company/' + company['id'],
                'Company shown in the stock CRM differs from the enrolled record')
    return True


def present(directory, rehearse, automatic=False):
    enrollment = private_json(directory / 'fixture/enrollment.json')
    prepared = private_json(directory / 'prepared.json')
    origin = enrollment['deployment']['origin']
    endpoint = urlsplit(origin)
    require(endpoint.scheme == 'http' and endpoint.hostname == '127.0.0.1' and endpoint.port
            and origin == f'http://127.0.0.1:{endpoint.port}'
            and prepared['deployment'] == enrollment['deployment']['deployment_id']
            and prepared['workspace'] == enrollment['workspace_id'], 'wrong presentation installation')
    inspected_origin(enrollment)
    worker = ShowRecord(secrets.token_hex(16), 'Twenty CRM · current worker requests', 'TWENTY_TASK_WAITING')
    output = directory / ('live-presentation-' + worker.id)
    output.mkdir(mode=0o700)
    capture = output / 'radar'
    capture.mkdir(mode=0o700)
    radar = RadarJournal(capture, secrets.token_hex(16))
    result = {'crm': 'WAITING', 'radar': 'WAITING', 'worker_incident': worker.id,
              'radar_incident': radar.incident}
    write(output / 'status.json', result)

    def radar_view():
        view = radar.view()
        view['outcomes'] = _outcomes(view, None)
        return view

    def walkthrough(page):
        page.locator('#system').select_option('')
        page.locator('#incident').select_option(radar.incident)
        page.evaluate("id=>location.hash='seven-layer?workers='+id", worker.id)
        expect(page.locator('.defense-ring')).to_have_count(7)
        expect(page.locator('#crm-requests')).to_be_visible(timeout=15000)
        with browser_page(page.context.browser, origin, no_viewport=True, native_assets=True) as crm:
            place((crm, page))
            if not sign_in(crm, page, directory, origin, prepared, automatic or rehearse, rehearse):
                return
            print('Workspace and both Company links verified. Starting real CRM requests.', flush=True)
            closing, delivery = threading.Event(), threading.Event()

            def before_note():
                require(delivery.wait(45) and not closing.is_set(), 'first two reads were not displayed')

            latest = (None, None)

            def progress(graph, report):
                nonlocal latest
                latest = (graph, report)
                worker.publish('TWENTY_TASK_ACTIVITY', graph, report)

            def observe(stage, row):
                radar.observe(stage, row)
                print('Software radar:', stage, flush=True)

            def run():
                try:
                    result['crm'] = 'RUNNING'
                    replace_private(output / 'status.json', canonical(result))
                    graph, report = exercise(directory, output / 'twenty', worker.id, before_note, progress)
                    require(report['manifest']['value']['workspace'] == prepared['workspace'], 'workspace mismatch')
                    worker.publish('TWENTY_TASK_VERIFIED', graph, report)
                    result['crm'] = 'VERIFIED'
                    print('Fresh Twenty worker requests verified.', flush=True)
                except Exception as error:
                    worker.publish('WORKER_FAILED', *latest)
                    result.update(crm='FAILED', crm_error=type(error).__name__)
                finally:
                    replace_private(output / 'status.json', canonical(result))
                try:
                    if closing.is_set():
                        return
                    result['radar'] = 'RUNNING'
                    replace_private(output / 'status.json', canonical(result))
                    code = exhibition_thirdparty.run(1, observer=observe, trigger='policy', analysis_fixture='review_only')
                    require(code == 0 and radar_view()['outcomes']['local']['state'] == 'verified',
                            'native software containment did not verify')
                    result['radar'] = 'VERIFIED'
                except Exception as error:
                    result.update(radar='FAILED', radar_error=type(error).__name__)
                finally:
                    radar.live = False
                    replace_private(output / 'status.json', canonical(result))

            thread = threading.Thread(target=run)
            thread.start()
            try:
                while thread.is_alive() and not page.is_closed() and not crm.is_closed():
                    if not delivery.is_set() and page.locator('[data-crm-slot]').count() == 2:
                        delivery.set()
                    page.wait_for_timeout(150)
                if rehearse:
                    require(not page.is_closed() and not crm.is_closed(), 'rehearsal closed before the final observation')
                if not page.is_closed() and not crm.is_closed():
                    if result['crm'] != 'VERIFIED' or result['radar'] != 'VERIFIED':
                        print('Live run incomplete; inspect the retained status and native evidence.', flush=True)
                        if not rehearse:
                            while not page.is_closed() and not crm.is_closed():
                                page.wait_for_timeout(200)
                        raise RuntimeError('live run incomplete; inspect status.json')
                    expect(page.locator('[data-crm-slot]')).to_have_count(4, timeout=15000)
                    expect(page.locator('[data-crm-slot="2"] summary')).to_contain_text('HTTP 403')
                    expect(page.locator('[data-crm-slot="3"] summary')).to_contain_text('HTTP 200')
                    expect(page.locator('.defense-ring[data-layer="6"]')).to_have_attribute('data-state', 'verified')
                    print('Both live cases verified. Close either window to finish.', flush=True)
                    if not rehearse:
                        while not page.is_closed() and not crm.is_closed():
                            page.wait_for_timeout(200)
            finally:
                closing.set()
                delivery.set()
                thread.join()

    with tempfile.TemporaryDirectory(dir=output) as tmp:
        incidents = [Incident(radar.incident, radar.report, view=radar_view),
                     Incident(worker.id, worker, view=lambda: dict(worker.view(), presentation_kind='twenty_live_workers'))]
        system_replay.present(Path(tmp), incidents, check=False, fullscreen=False,
                              walkthrough=walkthrough, windows_desktop=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rehearse', action='store_true', help='use the synthetic owner for a fresh live test')
    parser.add_argument('--auto-sign-in', action='store_true', help='sign in with the synthetic presenter and keep the live display open')
    args = parser.parse_args()
    os.umask(0o077)
    directory = ROOT / '.local/twenty-show'
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        flock(descriptor, LOCK_EX | LOCK_NB)
        present(directory, args.rehearse, args.auto_sign_in)
    finally:
        os.close(descriptor)


if __name__ == '__main__':
    main()
