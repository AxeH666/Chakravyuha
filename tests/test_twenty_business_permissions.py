import unittest
from unittest.mock import Mock

from tools.qualify_twenty_business_permissions import finish_member_qualification, observe
from tools.qualify_twenty_principals import NativeRefusal


class TwentyBusinessQualificationTests(unittest.TestCase):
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
