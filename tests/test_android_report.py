"""Exercise Android source trust, scope and ChakraView without a handset."""

from copy import deepcopy
from contextlib import redirect_stdout
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import StringIO
from ipaddress import IPv4Address
from pathlib import Path
import os
import tempfile
import time
import unittest
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters.android_report import AndroidLog, AndroidReport, REGISTRATION, SOURCE_ROLES
from chakravyuh.adapters.workload import sign
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.evidence import digest
from chakravyuh.incident_report import ReportDenied
from chakravyuh.operator_api import Account, APIError, Incident, OperatorAPI
from tools import android_camera_view
from tools.android_camera_setup import initialize


class AndroidReportTests(unittest.TestCase):
    def setUp(self):
        Path('.local').mkdir(mode=0o700, exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=Path('.local').resolve())
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.now = time.time_ns()

    def prepare(self, mode='OFF_DEVICE_FIXTURE'):
        roles = ('owner', 'report', *SOURCE_ROLES)
        self.keys = {role: Ed25519PrivateKey.generate() for role in roles}
        self.reg = {'schema': 'android-report-v1', 'system_id': '1' * 32, 'incident_id': '2' * 32,
                    'revision': 1, 'binding_sha256': '3' * 64, 'mode': mode,
                    'report_public': self.keys['report'].public_key().public_bytes_raw().hex(),
                    'sources': {role: self.keys[role].public_key().public_bytes_raw().hex() for role in SOURCE_ROLES}}
        self.registration = sign(self.reg, self.keys['owner'], REGISTRATION)
        self.logs = {role: AndroidLog(self.directory, role, self.keys[role], self.reg) for role in SOURCE_ROLES}

    def report(self):
        return AndroidReport(self.directory, self.registration, self.keys['owner'].public_key(),
                             self.keys['report'], now_ns=lambda: self.now)

    def record(self, role, kind, outcome, scope):
        return self.logs[role].record(kind, outcome, scope, digest({'kind': kind, 'outcome': outcome}),
                                      observed_ns=self.now)

    def test_refused_admission_is_visible_without_registering_a_system(self):
        self.prepare()
        self.record('android_backend', 'admission', 'refused', '4' * 64)
        report = self.report()
        self.assertIsNone(report.system_id)
        self.assertNotIn('adapter', report.view())
        self.assertEqual(report.view()['timeline'][0]['outcome'], 'refused')

    def test_independent_readback_and_conflicts(self):
        # Synthetic policy evidence exercises the live projection contract only.
        self.prepare('LIVE_DEVICE')
        request = '5' * 32
        self.record('android_backend', 'admission', 'admitted', '4' * 64)
        self.record('android_backend', 'photo', 'denied', request)
        report = self.report()
        self.assertEqual(report.view()['adapter']['verified_outcomes'], [])
        with self.assertRaises(ReportDenied):
            self.record('android_backend', 'camera', 'idle', request)
        self.record('android_observer', 'camera', 'idle', request)
        self.assertEqual(report.view()['adapter']['verified_outcomes'][0]['outcome'],
                         'UNAUTHORIZED_REMOTE_PHOTO_BLOCKED')
        self.record('android_observer', 'camera', 'activated', request)
        self.assertEqual(report.view()['adapter']['verified_outcomes'], [])
        for index in range(21):
            self.record('android_observer', 'camera', 'idle', f'{index:032x}')
        self.record('android_observer', 'camera', 'idle', request)
        self.assertEqual(report.view()['adapter']['verified_outcomes'], [])
        package_request = '8' * 64
        self.record('android_broker', 'package', 'suspended', package_request)
        self.record('android_broker', 'package', 'restored', package_request)
        self.assertEqual(report.view()['adapter']['verified_outcomes'], [])
        self.now += 16_000_000_000
        self.assertEqual(report.view()['freshness']['status'], 'stale')

    def test_export_pins_and_live_report_rollback(self):
        self.prepare()
        self.record('android_backend', 'admission', 'admitted', '4' * 64)
        backend = self.logs['android_backend'].path
        prefix = backend.read_bytes()
        report = self.report()
        self.record('android_backend', 'photo', 'denied', '5' * 32)
        exported = report()
        pins = {name: item['tail'] for name, item in exported['value']['artifacts'].items()}
        self.assertEqual(report.verify_download(exported, pins)['mode'], 'OFF_DEVICE_FIXTURE')
        tampered = deepcopy(exported)
        tampered['value']['artifacts']['android_backend']['entries'].pop()
        with self.assertRaises(ReportDenied):
            report.verify_download(tampered, pins)
        backend.write_bytes(prefix)
        with self.assertRaises(ReportDenied):
            report()

    def test_original_request_window_and_live_registry_pin(self):
        origin = self.now - 100_000_000_000
        observation = {'started_ns': self.now - 1_000_000_000, 'observed_ns': self.now}
        for state in ('uploaded', 'denied'):
            request = {'state': state, 'requested_ns': origin, 'terminal_ns': origin + 100_000_000}
            self.assertFalse(android_camera_view.observation_window(observation, request, self.now))
            request.update(requested_ns=self.now - 500_000_000, terminal_ns=self.now - 100_000_000)
            self.assertTrue(android_camera_view.observation_window(observation, request, self.now))
        camera, evidence = (self.directory / name for name in ('camera', 'evidence'))
        with redirect_stdout(StringIO()):
            initialize(SimpleNamespace(fixture=camera, address=IPv4Address('127.0.0.1'), profile='1' * 32,
                                       package='org.chakravyuh.camera', signer='2' * 64, minimum_app_version=1))
            android_camera_view.init(SimpleNamespace(camera_fixture=camera, directory=evidence))
        _, _, value = android_camera_view.trust(evidence)
        authority = (evidence / 'camera-authority').read_text()
        android_camera_view.load_log(evidence, 'android_backend', value['binding_sha256'], authority)
        with self.assertRaisesRegex(ValueError, 'authority differs'):
            android_camera_view.load_log(evidence, 'android_backend', value['binding_sha256'], '9' * 64)

    def test_overlapping_writers_respect_signature_order_and_capacity(self):
        self.prepare()
        role = 'android_backend'
        self.record(role, 'admission', 'admitted', '4' * 64)
        writers = [AndroidLog(self.directory, role, self.keys[role], self.reg) for _ in range(2)]
        barrier = Barrier(2)

        def append(index):
            barrier.wait(timeout=3)
            try:
                writers[index].record('photo', 'denied', f'{index:032x}', 'a' * 64, observed_ns=self.now)
            except ReportDenied as error:
                return str(error)
            return 'signed'

        with patch('chakravyuh.adapters.android_report.MAX_RECORDS', 2), ThreadPoolExecutor(2) as workers:
            futures = [workers.submit(append, index) for index in range(2)]
            self.assertCountEqual([future.result(timeout=5) for future in futures],
                                  ['signed', 'Android evidence capacity reached'])
            self.assertEqual(self.report().view()['evidence_counts'][role], 2)

    def test_browser_fixture_uses_existing_account_and_both_layouts(self):
        from playwright.sync_api import expect, sync_playwright

        self.prepare()
        self.record('android_backend', 'admission', 'admitted', '4' * 64)
        self.record('android_backend', 'photo', 'denied', '5' * 32)
        self.record('android_observer', 'camera', 'idle', '5' * 32)
        report = self.report()
        directory = self.directory / 'view'
        directory.mkdir(mode=0o700)
        pki = browser_pki(directory)
        token, other = 'a' * 64, 'b' * 64
        account = Account('android', sha256(token.encode()).hexdigest(), 'viewer',
                          frozenset({report.id}), self.now + 600 * 10**9)
        denied = Account('other', sha256(other.encode()).hexdigest(), 'viewer', frozenset(), self.now + 600 * 10**9)
        api = OperatorAPI(directory, accounts=[account, denied], incidents=[Incident(report.id, report, view=report.view)],
                          audit_key=Ed25519PrivateKey.generate(), certificate=pki / 'server.crt',
                          private_key=pki / 'server.key', dashboard=True)
        self.addCleanup(api.close)
        self.assertEqual(api.dispatch(denied, 'GET', '/api/systems', None)[1]['systems'], {})
        with self.assertRaises(APIError):
            api.dispatch(denied, 'GET', f'/api/incidents/{report.id}/view', None)
        api.start()
        os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(Path('.local/playwright-browsers').resolve()))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(ignore_https_errors=True)
            page.route('**/*', lambda route: route.continue_()
                       if route.request.url.startswith(api.origin + '/') else route.abort())
            page.goto(api.origin)
            page.locator('#access-token').fill(token)
            page.locator('#connect-form button').click()
            expect(page.locator('#connection')).to_have_text('Authenticated · viewer')
            expect(page.locator('#mode-banner')).to_have_attribute('data-mode', 'OFF_DEVICE_FIXTURE')
            expect(page.get_by_text('Registered Android test device')).to_be_visible()
            expect(page.get_by_text('No independently verified handset effect in this snapshot.')).to_be_visible()
            page.get_by_role('link', name='Investigate incident', exact=True).click()
            expect(page.get_by_role('heading', name='Incident investigation')).to_be_visible()
            expect(page.get_by_role('heading', name='Recent signed observations')).to_be_visible()
            browser.close()
