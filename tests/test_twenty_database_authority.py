"""Focused regressions for the Twenty runtime/migration database split."""
import unittest
from unittest.mock import Mock, patch

from tools import qualify_twenty_database_authority as authority
from tools.qualify_twenty_principals import NativeRefusal


class RuntimeIdentityTests(unittest.TestCase):
    def test_runtime_url_is_bound_to_the_expected_role_and_database(self):
        self.assertEqual(authority.runtime_url('secret'),
                         'postgres://twenty_runtime:secret@db:5432/default')

    def test_role_attributes_require_login_without_administrative_flags(self):
        with patch.object(authority, 'sql', return_value=Mock(
                returncode=0, stdout='t|f|f|f|f\n')):
            self.assertEqual(authority.role_attributes('db'), {
                'login': True, 'superuser': False, 'create_role': False,
                'create_database': False, 'bypass_rls': False})
        with patch.object(authority, 'sql', return_value=Mock(
                returncode=0, stdout='t|f|f\n')):
            with self.assertRaises(NativeRefusal):
                authority.role_attributes('db')

    def test_environment_extracts_the_runtime_user(self):
        values = ['A=1', 'PG_DATABASE_URL=postgres://twenty_runtime:p@db:5432/default']
        with patch.object(authority, 'run', return_value=__import__('json').dumps(values)):
            settings = authority.environment('server')
        self.assertEqual(settings['PG_DATABASE_URL'],
                         'postgres://twenty_runtime:p@db:5432/default')


class DenialTests(unittest.TestCase):
    def test_only_a_permission_denial_counts_as_a_denied_privilege(self):
        with patch.object(authority, 'psql_runtime', return_value=Mock(
                returncode=1, stdout='', stderr='ERROR: permission denied for schema public')):
            self.assertTrue(authority.deny_probe('server', 'p', 'CREATE TABLE x()')['permission_denied'])
        for result in (Mock(returncode=1, stdout='', stderr='syntax error'),
                       Mock(returncode=0, stdout='', stderr='')):
            with patch.object(authority, 'psql_runtime', return_value=result):
                self.assertFalse(authority.deny_probe('server', 'p', 'CREATE TABLE x()')['permission_denied'])


class ReadbackTests(unittest.TestCase):
    def test_exact_company_requires_the_bound_id_and_name(self):
        lab = Mock()
        company = {'id': 'company', 'name': 'Synthetic'}
        lab.rest.return_value = 200, {'data': {'company': company}}
        self.assertEqual(authority.exact_company(lab, 'session', company), company)
        lab.rest.return_value = 200, {'data': {'company': {'id': 'other', 'name': 'Synthetic'}}}
        with self.assertRaises(NativeRefusal):
            authority.exact_company(lab, 'session', company)


if __name__ == '__main__':
    unittest.main()