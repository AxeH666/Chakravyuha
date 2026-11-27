"""Browser-only navigation regression using synthetic API responses."""

import os
from pathlib import Path
import unittest
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]


class SystemNavigationTests(unittest.TestCase):
    def test_switching_systems_and_unavailable_incident(self):
        first, second = 'a' * 32, 'b' * 32
        grouped = {first: ['1' * 32, '2' * 32], second: ['3' * 32]}
        legacy = '4' * 32
        granted = [*grouped[first], *grouped[second], legacy]

        reset_posts = []
        fail_view = False

        def respond(route):
            nonlocal fail_view
            path = urlsplit(route.request.url).path
            if not path.startswith('/api/'):
                filename = {'/': 'index.html', '/app.js': 'app.js', '/app.css': 'app.css'}[path]
                route.fulfill(path=ROOT / 'web' / filename)
            elif path == '/api/incidents':
                route.fulfill(json={'role': 'operator', 'incidents': granted})
            elif path == '/api/systems':
                route.fulfill(json={'systems': grouped})
            elif path.endswith('/reset'):
                reset_posts.append(path)
                fail_view = True
                route.fulfill(status=503)
            elif path.endswith('/actions'):
                route.fulfill(json={'actions': []})
            else:
                incident = path.split('/')[3]
                if incident == grouped[first][1] or fail_view:
                    fail_view = False
                    route.fulfill(status=503)
                    return
                view = {'incident_id': incident, 'worlds': [], 'layers': [], 'timeline': [],
                        'controls': {'reset_expected_instance': 'd' * 64},
                        'scenario_runner': {'state': 'unavailable'},
                        'vault': {'status': 'UNKNOWN'}, 'analysis': {'status': 'offline'}}
                if incident != legacy:
                    system = first if incident in grouped[first] else second
                    view['adapter'] = {
                        'scope': 'synthetic navigation fixture', 'observation': 'fixture',
                        'components': [], 'verified_outcomes': [],
                        'registration': {'system_id': system, 'revision': 1,
                                         'registration_sha256': 'f' * 64, 'relationships': [],
                                         'project': 'project-' + system[0]}}
                route.fulfill(json=view)

        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(ROOT / '.local/playwright-browsers'))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={'width': 393, 'height': 851})
                errors = []
                page.on('pageerror', lambda error: errors.append(str(error)))
                page.route('**/*', respond)
                page.goto('https://viewer.test/')
                page.locator('#access-token').fill('e' * 64)
                page.locator('#connect-form button').click()
                main = page.locator('main')
                expect(main).to_contain_text('project-a')
                page.locator('#incident').select_option(grouped[first][1])
                expect(page.locator('#notice')).to_contain_text('unavailable')
                expect(main).not_to_contain_text('project-a')
                page.locator('#system').select_option(second)
                expect(main).to_contain_text('project-b')
                expect(page.locator('#incident')).to_have_value(grouped[second][0])
                self.assertTrue(page.evaluate('document.documentElement.scrollWidth === innerWidth'))
                page.locator('a[data-screen="simulation"]').click()
                reset = page.get_by_role('button', name='Archive & reset registered instance')
                expect(reset).to_be_enabled()
                page.once('dialog', lambda dialog: dialog.accept())
                reset.click()
                expect(page.locator('#notice')).to_contain_text('unavailable')
                page.locator('#refresh').click()
                expect(reset).to_be_disabled()
                expect(main).to_contain_text('Owner reconciliation required')
                self.assertEqual(len(reset_posts), 1)
                page.locator('a[data-screen="overview"]').click()
                page.locator('#system').select_option('')
                expect(main).to_contain_text('no signed system registration')
                expect(main).not_to_contain_text('project-b')
                page.locator('#system').select_option(second)
                expect(main).to_contain_text('project-b')
                page.locator('a[data-screen="simulation"]').click()
                expect(reset).to_be_disabled()
                expect(main).to_contain_text('Owner reconciliation required')
                page.locator('#disconnect').click()
                expect(page.locator('#system')).to_be_disabled()
                expect(page.locator('#incident')).to_be_disabled()
                self.assertEqual(errors, [])
            finally:
                browser.close()
