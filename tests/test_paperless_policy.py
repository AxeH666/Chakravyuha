import hashlib
"""Focused regressions for the Paperless document-policy qualifier."""
import unittest
from hashlib import sha256
from unittest.mock import Mock, patch

from tools import qualify_paperless_policy as policy


class PolicyRequestTests(unittest.TestCase):
    def test_seed_digest_and_scoped_flags(self):
        self.assertTrue(policy.seed_digest_value(b'pdf', hashlib.sha256(b'pdf').hexdigest()))
        self.assertFalse(policy.seed_digest_value(b'pdf', '0' * 64))
        self.assertTrue(policy.scoped_user_flags(
            {'is_superuser': False, 'is_staff': False, 'groups': []}))
        self.assertFalse(policy.scoped_user_flags(
            {'is_superuser': True, 'is_staff': False, 'groups': []}))
        self.assertFalse(policy.scoped_user_flags(
            {'is_superuser': False, 'is_staff': True, 'groups': []}))

    def test_cleanup_records_not_created_resources(self):
        app = Mock()
        with patch.object(policy, 'request', return_value=(204, {}, b'', 1)):
            rows = policy.cleanup_resources(app, 'token',
                                            {'user': None, 'target': None, 'sibling': None})
        self.assertEqual({row['status'] for row in rows.values()}, {'NOT CREATED'})

    def test_permission_payload_targets_view_users_only(self):
        app = Mock()
        app.profile = {'origin': 'http://127.0.0.1:23020'}
        with patch.object(policy, 'request', return_value=(200, {}, b'', 1)) as call:
            policy.set_permissions(app, 'token', 7, 9, [9])
        _app, method, path, payload, token = call.call_args.args
        self.assertEqual((method, path, token), ('PATCH', '/api/documents/7/', 'token'))
        self.assertEqual(payload, {'set_permissions': {
            'view': {'users': [9], 'groups': []},
            'change': {'users': None, 'groups': None}}})

    def test_denial_requires_no_document_metadata_or_bytes(self):
        lab = Mock(checks=[])
        app = Mock()
        row = {'document_id': 1, 'document_title': 'Secret', 'original_sha256': 'a' * 64}
        with patch.object(policy, 'request', side_effect=[
                (404, {'detail': 'Not found'}, b'{}', 1),
                (404, {}, b'Not found', 1)]):
            policy.denied(lab, app, 'token', row, operation='post_effect')
        with patch.object(policy, 'request', side_effect=[
                (200, {'title': row['document_title']}, b'{}', 1),
                (200, {}, b'%PDF-', 1)]):
            with self.assertRaises(RuntimeError):
                policy.denied(lab, app, 'token', row, operation='leaked')

    def test_cleanup_accepts_native_delete_statuses(self):
        app = Mock()
        with patch.object(policy, 'request', return_value=(204, {}, b'', 1)):
            rows = policy.cleanup_resources(app, 'token',
                                            {'user': 1, 'target': 2, 'sibling': 3})
        self.assertEqual({row['status'] for row in rows.values()}, {204})


if __name__ == '__main__':
    unittest.main()