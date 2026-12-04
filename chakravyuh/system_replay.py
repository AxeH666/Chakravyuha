"""Open the two pinned Docker qualification captures in read-only ChakraView."""

import argparse
from contextlib import nullcontext
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from playwright.sync_api import expect, sync_playwright

from chakravyuh import runtime
from chakravyuh.adapters.report import AdapterVerifier, AdapterView
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import canonical, digest
from chakravyuh.inventory import Inventory, historical
from chakravyuh.operator_api import Account, Incident, OperatorAPI


# Canonical digests independently compared with the retained owner trust and tail files.
CAPTURES = (
    ('Twenty CRM', 'adapter-d5-twenty-qualification.json',
     '5624a601888b8e670efb5d8329417f16ffb2637401d55fabdec663a5420c358c',
     '96262e5d9e682e61211b9349ab1a5b3794a9519db0f0dd3b0eaeda60273365f4'),
    ('Paperless-ngx', 'adapter-d6-paperless-reuse.json',
     '6980cef4b96e0f98ee5a29530cf6225271874a321fe5dec427ff5ba57a286a70',
     'df0a59df7d12d376a0ff1269515a99cc0a9092d9484aa696d1f3cdd7b7679e35'),
)


def public_key(encoded):
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(encoded))


class SystemCapture(AdapterVerifier):
    def __init__(self, label, export, trust_digest, tails_digest):
        trust, tails = export['public_trust'], export['pinned_tails']
        if digest(trust) != trust_digest or digest(tails) != tails_digest:
            raise ValueError('Capture trust or stream tail differs from the owner pin')
        super().__init__(
            incident_id=trust['incident_id'],
            keys={role: public_key(key) for role, key in trust['keys'].items()},
            registrations=trust['registrations'], capture_public=public_key(trust['capture_public']),
            report_public=public_key(trust['report_public']),
        )
        self._encoded_report = canonical(export['report'])
        snapshot = self()
        self.verify_download(snapshot, tails)
        self.last_evidence_ns = max((event['recorded_ns'] for event in snapshot['value']['timeline']
                                     if event['recorded_ns'] is not None), default=None)
        self.system_label = label

    def __call__(self):
        return json.loads(self._encoded_report)

    def view(self):
        result = AdapterView(self)()
        result['observed_at_ns'] = self.last_evidence_ns
        result['mode'] = 'HISTORICAL_REPLAY'
        result['freshness'] = {'status': 'replay'}
        result['adapter']['current_state'] = 'unknown'
        for row in result['adapter']['components']:
            row.update(state='unknown', identity='unknown', freshness='historical')
        return result


def load_incidents():
    incidents = []
    for label, filename, trust_digest, tails_digest in CAPTURES:
        path = runtime.ROOT / 'docs' / 'evidence' / filename
        export = json.loads(path.read_bytes())['qualification']['export']
        capture = SystemCapture(label, export, trust_digest, tails_digest)
        incidents.append(Incident(capture.id, capture, view=capture.view))
    return incidents


def check_screen_layouts(page):
    # An unchanged signed replay should keep a keyboard reader's place across a poll.
    expect(page.locator('main h1')).to_have_text('System overview')
    summary = page.locator('main details.action summary').first
    with page.expect_response(lambda r: r.url.endswith('/actions')):
        summary.focus()
    expect(page.locator('#refresh')).to_be_enabled()
    expect(summary).to_be_focused()
    links = page.get_by_role('navigation', name='Main navigation').get_by_role('link')
    for width, height in ((1920, 1080), (1440, 900), (1280, 720), (393, 851)):
        page.set_viewport_size({'width': width, 'height': height})
        for link in links.all():
            link.click()
            expect(link).to_have_attribute('aria-current', 'page')
            expect(page.locator('main h1')).to_have_text(link.inner_text())
            expect(page.locator('#mode-banner')).to_have_attribute('data-mode', 'HISTORICAL_REPLAY')
            if page.evaluate('document.documentElement.scrollWidth > innerWidth'):
                raise ValueError(f'{link.inner_text()} overflows the {width}px viewport')


def present(
    directory, incidents, *, check, check_fullscreen=False, walkthrough=None, fullscreen=True,
    windows_desktop=False,
):
    token = secrets.token_hex(32)
    sources = [historical(item.report, kind="docker") for item in incidents
               if isinstance(item.report, SystemCapture)]
    account = Account('historical-viewer', hashlib.sha256(token.encode()).hexdigest(), 'viewer',
                      frozenset(item.id for item in incidents), time.time_ns() + 3_600_000_000_000,
                      system_grants=frozenset(source.identity for source in sources))
    pki = browser_pki(directory)
    cert = x509.load_pem_x509_certificate((pki / 'server.crt').read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    api = OperatorAPI(directory, accounts=[account], incidents=incidents, dashboard=True,
                      inventory=Inventory(sources),
                      audit_key=Ed25519PrivateKey.generate(), certificate=str(pki / 'server.crt'),
                      private_key=str(pki / 'server.key'))
    api.start()
    try:
        launch_driver = nullcontext(None)
        if windows_desktop:
            from tools.twenty_windows_desktop import driver

            launch_driver = driver()
        with launch_driver as windows_chrome, sync_playwright() as playwright:
            executable = windows_chrome or os.environ.get('CHAKRA_PRESENTATION_CHROMIUM')
            if executable and not windows_chrome:
                # This optional presenter binary is preinstalled on the exhibition host.
                with Path(executable).open('rb') as binary:
                    actual = hashlib.file_digest(binary, 'sha256').hexdigest()
                if actual != '2d18db9d8608b052b6a552ee00ec1e830f93692e928b65ecc67d693bd33fe801':
                    raise ValueError('unrecognized presentation Chromium executable')
            browser = playwright.chromium.launch(
                executable_path=executable, headless=check, chromium_sandbox=bool(windows_chrome),
                args=['--ignore-certificate-errors-spki-list=' + pin],
            )
            try:
                page = browser.new_page(no_viewport=not check)
                if not check and fullscreen:
                    # Address the actual presentation window, including on multi-monitor WSLg.
                    session = page.context.new_cdp_session(page)
                    try:
                        window = session.send('Browser.getWindowForTarget')
                        session.send('Browser.setWindowBounds', {
                            'windowId': window['windowId'], 'bounds': {'windowState': 'fullscreen'},
                        })
                    finally:
                        session.detach()
                if windows_chrome:
                    # The independent operator API must keep serving the visible dashboard
                    # while the presenter runs workers or waits for terminal input.
                    page.route(re.compile(r'^(?!' + re.escape(api.origin + '/') + r')'), lambda route: route.abort())
                else:
                    page.route('**/*', lambda route: route.continue_() if route.request.url.startswith(api.origin + '/') else route.abort())
                page.goto(api.origin)
                page.locator('#access-token').fill(token)
                page.locator('#connect-form button').click()
                expect(page.locator('#connection')).to_have_text('Authenticated · viewer')
                if walkthrough is not None:
                    walkthrough(page)
                    return
                for item in incidents if check else incidents[:1]:
                    page.locator('#system').select_option(item.report.system_id)
                    expect(page.locator('#mode-banner')).to_have_attribute('data-mode', 'HISTORICAL_REPLAY')
                    if check:
                        projection = item.view()['adapter']
                        expect(page.locator('main details.action')).to_have_count(len(projection['components']))
                        expect(page.locator('main')).to_contain_text(projection['registration']['registration_sha256'])
                        expect(page.locator('.recorded-outcome')).to_have_count(len(projection['verified_outcomes']))
                        page.get_by_role('link', name='Investigate incident', exact=True).click()
                        expect(page.get_by_role('heading', name='Incident investigation')).to_be_visible()
                        expect(page.locator('main')).to_contain_text('Recent signed observations')
                        page.locator('nav a[data-screen="overview"]').click()
                if check:
                    check_screen_layouts(page)
                    print('Verified both signed captures and all ChakraView screens at four viewport sizes.')
                elif check_fullscreen:
                    page.wait_for_function('innerWidth === screen.width && innerHeight === screen.height')
                    width, height = page.evaluate('[innerWidth, innerHeight]')
                    print(f'Authenticated replay fills the display at {width}×{height}.')
                else:
                    print('Showing historical system captures. Close the window to finish.', flush=True)
                    page.wait_for_event('close', timeout=0)
            finally:
                browser.close()
    finally:
        api.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument('--check-fullscreen', action='store_true', help='verify native fullscreen on the attached display and exit')
    checks.add_argument('--check', action='store_true', help='verify both systems in headless Chromium and exit')
    args = parser.parse_args()
    incidents = load_incidents()
    os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(runtime.ROOT / '.local/playwright-browsers'))
    base = runtime.ROOT / '.local'
    base.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='system-replay-', dir=base) as directory:
        present(Path(directory), incidents, check=args.check, check_fullscreen=args.check_fullscreen)


if __name__ == '__main__':
    main()
