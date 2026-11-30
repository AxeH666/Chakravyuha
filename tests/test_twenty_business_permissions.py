import unittest
from unittest.mock import Mock

from tools.qualify_twenty_business_permissions import browser_page, finish_member_qualification, observe
from tools.qualify_twenty_principals import NativeRefusal


class TwentyBusinessQualificationTests(unittest.TestCase):
    def test_windows_asset_filter_only_skips_the_prepared_origin_asset_directory(self):
        browser = Mock()
        origin = 'http://127.0.0.1:23944'
        with browser_page(browser, origin, native_assets=True):
            pattern, handler = browser.new_context.return_value.route.call_args.args
            self.assertIsNone(pattern.search(origin + '/assets/app.js'))
            for path, allowed in (
                (origin + '/graphql', True),
                (origin + '/assets-extra/app.js', True),
                ('http://127.0.0.1:23945/assets/app.js', False),
                ('https://127.0.0.1:23944/assets/app.js', False),
                ('http://localhost:23944/assets/app.js', False),
            ):
                with self.subTest(path=path):
                    self.assertIsNotNone(pattern.search(path))
                    route = Mock()
                    route.request.url = path
                    handler(route)
                    (route.continue_ if allowed else route.abort).assert_called_once_with()

    def test_rest_concealment_requires_reachable_selective_read(self):
        lab = Mock()
        company = {'id': 'company-id', 'name': 'Synthetic company'}
        for status, record in ((401, None), (403, None), (200, None)):
            with self.subTest(status=status):
                lab.request.return_value = status, {'data': {'company': record}}, b'{}', 1.0
                with self.assertRaises(NativeRefusal):
                    observe(lab, 'REST', 'field_concealment', 'session', company, 192,
                            concealed=True)

        lab.request.return_value = 200, {'data': {'company': company}}, b'{}', 1.0
        observe(lab, 'REST', 'field_concealment', 'session', company, 192, concealed=True)
        self.assertTrue(lab.step.call_args.kwargs['check'])

    def test_blocked_browser_phase_is_not_a_scoped_pass(self):
        for phase in ('baseline', 'restricted'):
            with self.subTest(phase=phase):
                attempt = Mock()
                checks = {'baseline': 'PASS', 'restricted': 'PASS'}
                checks[phase] = 'BLOCKED'
                with self.assertRaises(SystemExit) as error:
                    finish_member_qualification(attempt, checks)
                self.assertNotEqual(error.exception.code, 0)
                attempt.finish.assert_called_once_with('BLOCKED')

        attempt = Mock()
        finish_member_qualification(attempt, {'baseline': 'PASS', 'restricted': 'PASS'})
        attempt.finish.assert_called_once_with('SCOPED_PASS')


if __name__ == '__main__':
    unittest.main()
