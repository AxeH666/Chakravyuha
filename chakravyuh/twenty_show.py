"""Present the stock Twenty UI and independently verified task decisions in ChakraView."""

import argparse
from contextlib import nullcontext
from fcntl import flock, LOCK_EX, LOCK_NB
import os
from pathlib import Path
import secrets
import select
import sys
import tempfile
from urllib.parse import urlsplit

from playwright.sync_api import expect
from chakravyuh import system_replay
from chakravyuh.demo_proof import require
from chakravyuh.worker_show import ShowRecord, catalogue
from tools.application_profiles import private_json
from tools.qualify_docker_observation import ROOT, write
from tools.qualify_twenty_business_permissions import (
    browser_login,
    browser_page,
    complete_profile,
    skip_invites,
    wait_for_onboarding_page,
)
from tools.qualify_twenty_principals import data_record
from tools.qualify_twenty_segmented_origin import retire
from tools.twenty_principal_lab import attempt_for
from tools.twenty_presenter_windows import alongside
from tools.twenty_task_lab import exercise, inspected_origin, prepare


def open_companies(crm, directory):
    fixture = directory / 'fixture'
    enrollment = private_json(fixture / 'enrollment.json')
    prepared = private_json(directory / 'prepared.json')
    require(enrollment['workspace_id'] == prepared['workspace'], 'wrong browser workspace')
    origin = enrollment['deployment']['origin']
    observed_workspaces = set()

    def current_user(response):
        if (
            response.url == origin + '/metadata'
            and response.status == 200
            and response.request.method == 'POST'
            and (response.request.post_data_json or {}).get('operationName') == 'GetCurrentUser'
        ):
            user = data_record(response.json(), 'currentUser') or {}
            identity = (user.get('currentWorkspace') or {}).get('id')
            if identity:
                observed_workspaces.add(identity)

    crm.on('response', current_user)
    browser_login(crm, origin, private_json(fixture / 'accounts.json')['owner'])
    stage = wait_for_onboarding_page(crm, accept_home=True)
    if stage == '/create/profile':
        complete_profile(crm, 'CRM Presenter')
        crm.wait_for_url(lambda u: urlsplit(u).path != '/create/profile', wait_until='domcontentloaded')
        crm.reload(wait_until='domcontentloaded')
        stage = wait_for_onboarding_page(crm, accept_home=True)
    if stage == '/invite-team':
        status, errors, body = skip_invites(crm)
        require(
            status == 200 and not errors and data_record(body, 'sendInvitations'), 'presenter onboarding'
        )
    if stage == '/home':
        crm.goto(origin + '/objects/companies', wait_until='domcontentloaded')
    for company in prepared['companies'].values():
        link = crm.get_by_role('link', name=company['name'], exact=True)
        target = urlsplit(link.get_attribute('href'))
        require(
            not target.scheme and not target.netloc and target.path == '/object/company/' + company['id'],
            'browser link targets different Company',
        )
    company = prepared['companies']['billing_b']

    def detail(response):
        return (
            urlsplit(response.url).path == '/graphql'
            and response.request.method == 'POST'
            and (response.request.post_data_json or {}).get('operationName') == 'FindOneCompany'
            and (data_record(response.json(), 'company') or {}).get('id') == company['id']
        )

    with crm.expect_response(detail) as observed:
        crm.get_by_role('link', name=company['name'], exact=True).click()
    require(
        observed.value.status == 200
        and data_record(observed.value.json(), 'company')['name'] == company['name'],
        'browser Company readback',
    )
    crm.get_by_role('heading', name=company['name'], exact=True).wait_for()
    crm.remove_listener('response', current_user)
    require(observed_workspaces == {prepared['workspace']}, 'authenticated presenter workspace readback')
    return dict(
        workspace=next(iter(observed_workspaces)),
        workspace_source='browser GetCurrentUser.currentWorkspace',
        company=company['id'],
        company_source='browser FindOneCompany',
        native_status=observed.value.status,
    )


def show(directory, *, check=False, rehearse=False):
    os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(ROOT / '.local/playwright-browsers'))
    cached = Path.home() / '.cache/ms-playwright/chromium-1228/chrome-linux64/chrome'
    if cached.is_file():
        os.environ.setdefault('CHAKRA_PRESENTATION_CHROMIUM', str(cached))
    windows_desktop = not check and 'microsoft' in Path('/proc/sys/kernel/osrelease').read_text().lower()
    if windows_desktop:
        print(
            'Opening Twenty CRM and ChakraView on the Windows desktop. Checking the isolated workspace…',
            flush=True,
        )
    incident = secrets.token_hex(16)
    evidence = directory / ('run-' + incident)
    attempt = attempt_for('twenty_task_presentation', directory / 'attempts')
    record = ShowRecord(incident, 'Twenty CRM · live worker tasks', 'TWENTY_TASK_WAITING')

    def walkthrough(page):
        page.locator('#system').select_option(incident)
        page.locator('a[data-screen="investigation"]').click()
        enrollment = private_json(directory / 'fixture' / 'enrollment.json')
        with browser_page(
            page.context.browser, enrollment['deployment']['origin'],
            no_viewport=not check, native_assets=windows_desktop,
        ) as crm:
            if windows_desktop:
                from tools.twenty_windows_desktop import place

                windows = nullcontext(place((crm, page)))
            else:
                windows = nullcontext(None) if check else alongside((crm, page))
            with windows as bounds:
                attempt.update(window_bounds=bounds, windows_desktop_verified=windows_desktop)
                if windows_desktop:
                    print(
                        'Both windows are visible on Windows. Signing in to the synthetic CRM and starting the workers…',
                        flush=True,
                    )
                browser_receipt = open_companies(crm, directory)
                attempt.update(browser_receipt=browser_receipt)

                def select_investigation():
                    page.locator('#system').select_option(incident)
                    page.locator('a[data-screen="investigation"]').click()
                    page.locator('#refresh').click()

                def before_note():
                    if windows_desktop:
                        select_investigation()
                    expect(page.locator('[data-slot]')).to_have_count(2, timeout=15000)
                    print(
                        'Two CRM reads verified. Press Enter in this terminal to deliver the scripted note.',
                        flush=True,
                    )
                    if not (check or rehearse):
                        require(
                            select.select([sys.stdin], [], [], 120)[0] and sys.stdin.readline(),
                            'note delivery timed out',
                        )

                def progress(graph, report):
                    record.publish('TWENTY_TASK_ACTIVITY', graph, report)

                try:
                    graph, report = exercise(directory, evidence, incident, before_note, progress)
                    require(
                        report['manifest']['value']['records']['billing_b']['id']
                        == browser_receipt['company']
                        and graph.scope['incident'] == report['manifest']['value']['incident']
                        and report['manifest']['value']['workspace'] == browser_receipt['workspace'],
                        'CRM interface and ingress identify different records',
                    )
                    record.publish('TWENTY_TASK_VERIFIED', graph, report)
                    if windows_desktop:
                        select_investigation()
                    expect(page.locator('#mode-banner')).to_have_attribute(
                        'data-mode', 'TWENTY_TASK_VERIFIED', timeout=15000
                    )
                    expect(page.locator('[data-slot]')).to_have_count(4)
                    expect(page.locator('[data-slot="2"]')).to_contain_text('HTTP 403')
                    expect(page.locator('[data-slot="3"]')).to_contain_text('HTTP 200')
                    page.locator('[data-slot="2"] summary').click()
                    expect(page.locator('[data-slot="2"] pre')).to_contain_text(
                        '"protected_bytes_in_denial": 0'
                    )
                    if windows_desktop:
                        # The operator just focused the terminal to deliver the note.
                        attempt.update(verified_result_bounds=place((crm, page), monitor=bounds[0]['monitor']))
                    if check or rehearse:
                        page.locator('a[data-screen="overview"]').click()
                        page.get_by_label('Relationship query').select_option('permissions')
                        page.get_by_label('Asset or task').select_option('Customer account lookup')
                        expect(page.locator('#relationship-results')).to_contain_text(
                            'Northwind Customer Account'
                        )
                        page.get_by_label('Relationship query').select_option('neighbors')
                        page.get_by_label('Asset or task').select_option('Contoso Billing Account')
                        expect(page.locator('#relationship-results')).to_contain_text('denied read')
                        page.locator('a[data-screen="investigation"]').click()
                        crm.screenshot(path=str(evidence / 'crm.png'))
                        page.screenshot(path=str(evidence / 'chakraview.png'))
                    print(
                        'Verified Twenty task denial, zero protected bytes, and continued billing access.',
                        flush=True,
                    )
                    if not (check or rehearse):
                        print(
                            'Inspect the evidence, then press Enter in this terminal to close the presentation.',
                            flush=True,
                        )
                        while not page.is_closed() and not crm.is_closed():
                            if select.select([sys.stdin], [], [], 0.15)[0]:
                                sys.stdin.readline()
                                break
                            page.wait_for_timeout(50)
                except BaseException:
                    record.publish('WORKER_FAILED')
                    raise

    try:
        inspected_origin(private_json(directory / 'fixture' / 'enrollment.json'))
        incidents = [system_replay.Incident(record.id, record, view=record.view), *catalogue()]
        with tempfile.TemporaryDirectory(dir=directory) as temp:
            system_replay.present(
                Path(temp),
                incidents,
                check=check,
                walkthrough=walkthrough,
                fullscreen=False,
                windows_desktop=windows_desktop,
            )
        attempt.update(exercise=evidence.name, rehearsal=bool(check or rehearse), headless=check)
        attempt.finish('PASS')
    except BaseException as error:
        attempt.update(exercise=evidence.name)
        attempt.finish('FAIL', error_type=type(error).__name__)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=ROOT / '.local/twenty-show')
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--prepare', type=Path, metavar='PINNED_COMPOSE')
    actions.add_argument('--retire', action='store_true')
    actions.add_argument('--check', action='store_true', help='headless rehearsal')
    actions.add_argument(
        '--rehearse',
        action='store_true',
        help='rehearse both visible windows and trigger the note automatically',
    )
    parser.add_argument('--port', type=int, default=23941)
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.directory.absolute()
    base = ROOT / '.local'
    require(
        directory == directory.resolve() and directory != base and directory.is_relative_to(base),
        'choose a show directory below this checkout’s .local directory',
    )
    if args.prepare:
        prepare(directory, args.prepare, args.port)
        return
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(
            os.fstat(descriptor).st_uid == os.getuid() and not os.fstat(descriptor).st_mode & 0o077,
            'owner-private show directory required',
        )
        flock(descriptor, LOCK_EX | LOCK_NB)
        if args.retire:
            prepared = private_json(directory / 'prepared.json')
            fixture = private_json(directory / 'fixture/deployment.json')
            require(
                fixture['deployment_id'] == prepared['deployment']
                and fixture['owner'] == 'twenty-principal-lab'
                and fixture['project'] == 'twenty-principals-' + fixture['deployment_id'][:12],
                'different fixture',
            )
            write(directory / 'retired.json', retire(fixture))
        else:
            show(directory, check=args.check, rehearse=args.rehearse)
    finally:
        os.close(descriptor)


if __name__ == '__main__':
    main()
