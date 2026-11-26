"""Focused regressions for the Twenty attachment and CSV qualifier."""
import base64
import json
import time
import unittest
from unittest.mock import Mock, patch

from tools import qualify_twenty_data_transfer as transfer
from tools.qualify_twenty_principals import NativeRefusal


def token(created, lifetime):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')
    return '.'.join((part({'alg': 'none'}), part({'iat': created, 'exp': created + lifetime}), 'signature'))


class TransferLinkTests(unittest.TestCase):
    def test_link_must_keep_the_owned_origin_route_and_single_token(self):
        lab = Mock(origin='http://127.0.0.1:23035')
        valid = 'http://127.0.0.1:23035/file/files-field/' + 'a' * 32 + '?token=a.b.c'
        self.assertEqual(transfer.local_link(lab, valid, '/file/files-field/' + 'a' * 32),
                         '/file/files-field/' + 'a' * 32 + '?token=a.b.c')
        for value in (
            'http://127.0.0.1:23036/file/files-field/' + 'a' * 32 + '?token=a.b.c',
            'http://127.0.0.1:23035/rest/companies/' + 'a' * 32 + '?token=a.b.c',
            'http://127.0.0.1:23035/file/files-field/' + 'a' * 32 + '?token=a.b',
            'http://127.0.0.1:23035/file/files-field/' + 'a' * 32 + '?token=a.b.c&extra=1',
        ):
            with self.subTest(value=value):
                with self.assertRaises(NativeRefusal):
                    transfer.local_link(lab, value, '/file/files-field/' + 'a' * 32)

    def test_token_expiry_requires_the_declared_lifetime_and_a_future_expiry(self):
        now = int(time.time())
        path = '/file?token=' + token(now, 20)
        expiry = transfer.token_expiry(path, 20)
        self.assertEqual(expiry, now + 20)
        with self.assertRaises(NativeRefusal):
            transfer.token_expiry(path, 60)
        with self.assertRaises(NativeRefusal):
            transfer.token_expiry('/file?token=' + token(now - 30, 20), 20)


class TransferReadTests(unittest.TestCase):
    def setUp(self):
        self.lab = Mock()
        self.digest = patch.object(transfer, 'retain_body', return_value='d' * 64)
        self.digest.start()
        self.addCleanup(self.digest.stop)

    def test_denial_requires_a_native_refusal_without_the_protected_bytes(self):
        self.lab.request.return_value = 403, {'message': 'Forbidden'}, b'Forbidden', 1.0
        transfer.transfer_read(self.lab, 'denied', '/file', b'protected\n', denied=(403,))
        self.lab.step.assert_called_once()
        self.assertTrue(self.lab.step.call_args.kwargs['check'])

        self.lab.step.reset_mock()
        self.lab.request.return_value = 403, {'message': 'Forbidden'}, b'protected\n', 1.0
        with self.assertRaises(NativeRefusal):
            transfer.transfer_read(self.lab, 'leaked', '/file', b'protected\n', denied=(403,))
        self.lab.step.assert_called_once()
        self.assertFalse(self.lab.step.call_args.kwargs['check'])

    def test_success_requires_the_exact_bounded_bytes(self):
        self.lab.request.return_value = 200, None, b'protected\n', 1.0
        transfer.transfer_read(self.lab, 'exact', '/file', b'protected\n')
        self.assertEqual(self.lab.step.call_args.kwargs['exact_bytes'], len(b'protected\n'))

        self.lab.step.reset_mock()
        self.lab.request.return_value = 200, None, b'protected', 1.0
        with self.assertRaises(NativeRefusal):
            transfer.transfer_read(self.lab, 'partial', '/file', b'protected\n')
        self.lab.step.assert_called_once()
        self.assertFalse(self.lab.step.call_args.kwargs['check'])


class CsvReadTests(unittest.TestCase):
    def setUp(self):
        self.lab = Mock()
        digest = patch.object(transfer, 'retain_body', return_value='d' * 64)
        digest.start()
        self.addCleanup(digest.stop)
        self.company = {'id': '00000000-0000-0000-0000-000000000001', 'name': 'Synthetic'}

    def test_denial_must_not_contain_any_company_value(self):
        self.lab.request.return_value = 403, {'message': 'Forbidden'}, b'Forbidden', 1.0
        transfer.csv_read(self.lab, 'denied', '/file', 'session', self.company, denied=(403,))
        self.assertTrue(self.lab.step.call_args.kwargs['check'])

        self.lab.step.reset_mock()
        self.lab.request.return_value = 403, {'message': 'Forbidden'}, b'Synthetic', 1.0
        with self.assertRaises(NativeRefusal):
            transfer.csv_read(self.lab, 'leaked', '/file', 'session', self.company, denied=(403,))

    def test_success_requires_the_exact_one_row_projection(self):
        self.lab.request.return_value = (200, None,
            b'Id,Name\n00000000-0000-0000-0000-000000000001,Synthetic\n', 1.0)
        transfer.csv_read(self.lab, 'exact', '/file', 'session', self.company)
        self.assertEqual(self.lab.step.call_args.kwargs['exact_rows'], 1)


class ScopedRoleTests(unittest.TestCase):
    def setUp(self):
        self.enrolled = {'member_id': 'member', 'roles': [{'id': 'original'}]}

    def test_original_role_restores_when_a_scoped_check_fails(self):
        lab = Mock()
        assign = patch.object(transfer, 'assignment').start()
        check = patch.object(transfer, 'check_member').start()
        self.addCleanup(patch.stopall)
        with self.assertRaises(RuntimeError):
            with transfer.scoped_role(lab, 'owner', 'session', self.enrolled, 'limited'):
                raise RuntimeError('scoped check failed')
        self.assertEqual([call.args[3] for call in assign.call_args_list],
                         ['limited', 'original'])
        self.assertEqual(check.call_count, 1)

    def test_original_role_restores_when_the_initial_assignment_raises(self):
        lab = Mock()
        assign = patch.object(transfer, 'assignment').start()
        patch.object(transfer, 'check_member').start()
        self.addCleanup(patch.stopall)
        assign.side_effect = [NativeRefusal('assignment readback failed'), None]
        with self.assertRaises(NativeRefusal):
            with transfer.scoped_role(lab, 'owner', 'session', self.enrolled, 'limited'):
                self.fail('scoped body must not run')
        self.assertEqual([call.args[3] for call in assign.call_args_list],
                         ['limited', 'original'])


if __name__ == '__main__':
    unittest.main()