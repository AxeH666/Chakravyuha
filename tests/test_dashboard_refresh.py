"""Browser regressions for ordinary incidents without radar or adapter telemetry."""
import os
import time
from pathlib import Path
import unittest
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]


class DashboardRefreshTests(unittest.TestCase):
    def setUp(self):
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(ROOT / '.local/playwright-browsers'))
        chromium = self.enterContext(sync_playwright()).chromium
        browser = chromium.launch()
        self.addCleanup(browser.close)
        self.page = browser.new_page()
        self.incident = '1' * 32
        self.action = {'request_id': '2' * 64, 'state': 'awaiting_approval',
                       'intent': {'action': 'test action', 'family_alias': 'fixture', 'policy': 'test'}}
        self.available = True
        self.hold = False
        self.held = []
        self.submissions = []
        self.view = {'incident_id': self.incident, 'worlds': [], 'layers': [], 'timeline': [],
                     'vault': {'status': 'UNKNOWN'}, 'coverage': {}, 'analysis': {'status': 'offline'},
                     'scenario_runner': {'state': 'ready', 'catalogue': []}, 'controls': {}}
        self.page.route('**/*', self.respond)
        self.page.goto('https://viewer.test/#vault')
        self.page.locator('#access-token').fill('e' * 64)
        self.page.locator('#connect-form button').click()
        self.approve = self.page.get_by_role('button', name='Submit signed approval')
        expect(self.approve).to_be_enabled()

    def respond(self, route):
        path = urlsplit(route.request.url).path
        if not path.startswith('/api/'):
            route.fulfill(path=ROOT / 'web' / (path.strip('/') or 'index.html'))
        elif path == '/api/incidents':
            route.fulfill(json={'role': 'operator', 'incidents': [self.incident]})
        elif path == '/api/systems':
            route.fulfill(json={'systems': {}})
        elif path.endswith('/actions'):
            if self.hold:
                self.held.append(route)
            else:
                route.fulfill(json={'actions': [self.action]})
        elif path.endswith('/approve'):
            self.submissions.append(route.request.post_data_json)
            route.fulfill(json={'state': 'denied'})
        elif self.available:
            route.fulfill(json=self.view)
        else:
            route.fulfill(status=503)

    def test_operator_receives_changed_action_and_recovers_after_outage(self):
        self.action['state'] = 'approved'
        execute = self.page.get_by_role('button', name='Execute registered action')
        expect(execute).to_be_enabled(timeout=6500)
        expect(self.approve).to_have_count(0)
        self.available = False
        expect(self.page.locator('#connection')).to_contain_text('Disconnected', timeout=6500)
        expect(execute).to_have_count(0)
        self.available = True
        expect(execute).to_be_enabled(timeout=6500)

    def test_approval_draft_survives_a_poll_in_flight(self):
        self.approve.click()
        draft = self.page.locator('#approval-json')
        draft.fill('{"test":"draft"}')
        self.hold = True
        with self.page.expect_request(lambda req: req.url.endswith('/actions')):
            pass
        submit = self.page.get_by_role('button', name='Submit approval', exact=True)
        self.page.locator('#approval-form').evaluate('(form) => form.requestSubmit()')
        expect(draft).to_be_visible()
        expect(draft).to_have_value('{"test":"draft"}')
        self.assertEqual(self.submissions, [])
        self.hold = False
        self.held.pop().fulfill(json={'actions': [self.action]})
        expect(submit).to_be_enabled()
        submit.click()
        expect(draft).to_be_hidden()
        expect(self.page.locator('#notice')).to_contain_text('Service returned denied')
        self.assertEqual([post['approval'] for post in self.submissions], ['{"test":"draft"}'])

    def test_fresh_evidence_expires_while_the_next_poll_is_stalled(self):
        self.view.update(mode='LIVE_CAPTURE', freshness={'status': 'fresh', 'event_ns': time.time_ns(),
                                                         'stale_after_ns': 4_000_000_000})
        self.page.locator('#refresh').click()
        banner = self.page.locator('#mode-banner')
        expect(banner).to_have_attribute('data-freshness', 'fresh')
        self.hold = True
        with self.page.expect_request(lambda req: req.url.endswith('/actions')):
            pass
        try:
            expect(banner).to_have_attribute('data-freshness', 'stale', timeout=5500)
        finally:
            self.hold = False
            self.held.pop().fulfill(json={'actions': [self.action]})

    def test_withdrawn_request_closes_the_approval_draft(self):
        self.approve.click()
        self.page.locator('#approval-json').fill('{"test":"draft"}')
        self.action['state'] = 'denied'
        expect(self.page.locator('#approval-dialog')).to_be_hidden(timeout=6500)
        expect(self.page.locator('#approval-json')).to_have_value('')
        expect(self.approve).to_have_count(0)
        self.assertEqual(self.submissions, [])

    def test_changed_catalogue_preserves_choice_and_withdraws_removed_choice(self):
        catalogue = [{'id': name, 'name': name} for name in ('first', 'second')]
        self.view['scenario_runner']['catalogue'] = catalogue
        self.page.locator('#refresh').click()
        self.page.locator('nav a[data-screen=simulation]').click()
        choice = self.page.locator('#scenario-choice')
        choice.select_option('second')
        catalogue.insert(0, {'id': 'third', 'name': 'third'})
        expect(choice.locator('option')).to_have_count(3, timeout=6500)
        expect(choice).to_have_value('second')
        catalogue.pop()
        expect(choice.locator('option')).to_have_count(2, timeout=6500)
        expect(choice).to_have_value('')
        expect(self.page.get_by_role('button', name='Run selected scenario')).to_be_disabled()

    def test_pending_operation_cannot_overwrite_disconnect_or_enable_a_second_dispatch(self):
        pending = []
        self.page.route('**/approve', lambda route: pending.append(route))
        self.approve.click()
        self.page.locator('#approval-json').fill('{"test":"draft"}')
        with self.page.expect_request(lambda req: req.url.endswith('/approve')):
            self.page.get_by_role('button', name='Submit approval', exact=True).click()
        expect(self.page.locator('#refresh')).to_be_disabled()
        self.page.locator('#disconnect').click()
        with self.page.expect_event('requestfinished', predicate=lambda req: req.url.endswith('/approve')):
            pending.pop().fulfill(json={'state': 'approved'})
        expect(self.page.locator('#notice')).to_contain_text('Disconnected')
        expect(self.page.locator('#approval-json')).to_have_value('')

    def test_pending_report_is_discarded_after_disconnect(self):
        self.view.update(report_digest='fixture', exposure={'scope': 'test'})
        self.page.locator('#refresh').click()
        self.page.locator('nav a[data-screen=incident-reports]').click()
        pending = []
        self.page.route('**/report', lambda route: pending.append(route))
        self.page.evaluate("() => { URL.createObjectURL=()=>{window.createdDownload=true;return 'blob:test'} }")
        with self.page.expect_request(lambda req: req.url.endswith('/report')):
            self.page.get_by_role('button', name='Download JSON').click()
        self.page.locator('#disconnect').click()
        with self.page.expect_event('requestfinished', predicate=lambda req: req.url.endswith('/report')):
            pending.pop().fulfill(json={'test': 'report'})
        # Yield to the browser so the fetch continuation can process the delivered body.
        self.page.evaluate('new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))')
        self.assertFalse(self.page.evaluate('Boolean(window.createdDownload)'))
