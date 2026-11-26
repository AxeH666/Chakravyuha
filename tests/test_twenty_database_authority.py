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
                returncode=0, stdout='t|f|f|f|f|f\n')):
            self.assertEqual(authority.role_attributes('db'), {
                'login': True, 'superuser': False, 'create_role': False,
                'create_database': False, 'replication': False, 'bypass_rls': False})
        with patch.object(authority, 'sql', return_value=Mock(
                returncode=0, stdout='t|f|f\n')):
            with self.assertRaises(NativeRefusal):
                authority.role_attributes('db')

    def test_owner_password_must_not_appear_in_runtime_environment(self):
        self.assertTrue(authority.credential_absent(
            {'PG_DATABASE_URL': 'postgres://twenty_runtime:runtime@db:5432/default'}, 'owner'))
        self.assertFalse(authority.credential_absent(
            {'PG_DATABASE_URL': 'postgres://twenty_runtime:owner@db:5432/default'}, 'owner'))

    def test_application_sessions_are_bound_to_container_addresses(self):
        output = ('twenty_runtime|twenty-server|172.18.0.2|active\n'
                  'twenty_runtime|qualifier_probe|172.18.0.2|active\n'
                  'twenty_runtime|twenty-worker|172.18.0.3|idle\n')
        with patch.object(authority, 'sql', return_value=Mock(
                returncode=0, stdout=output)):
            sessions = authority.app_sessions('db', {
                'server': {'172.18.0.2'}, 'worker': {'172.18.0.3'}})
        self.assertEqual(sessions, {'server': True, 'worker': True, 'sessions': 2})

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


class MetadataTests(unittest.TestCase):
    def test_metadata_change_distinguishes_allowed_denied_and_inconclusive(self):
        lab = Mock()
        lab.request.return_value = 200, {'data': {'createOneField': {'id': 'field'}}}, b'', 1
        self.assertEqual(authority.metadata_change(lab, 'owner', 'object')['outcome'], 'allowed')
        lab.request.return_value = 200, {'errors': [{
            'message': 'permission denied for schema workspace',
            'extensions': {'code': 'INTERNAL_SERVER_ERROR'}}],
            'data': {'createOneField': None}}, b'', 1
        self.assertEqual(authority.metadata_change(lab, 'owner', 'object')['outcome'], 'denied')
        lab.request.return_value = 200, {'errors': [{
            'message': "Migration action 'create' for 'fieldMetadata' failed",
            'extensions': {'code': 'APPLICATION_INSTALLATION_FAILED',
                           'errors': {'workspaceSchema': {
                               'message': 'must be owner of table company',
                               'code': '42501'}}}}],
            'data': None}, b'', 1
        result = authority.metadata_change(lab, 'owner', 'object')
        self.assertEqual(result['outcome'], 'denied')
        self.assertEqual(result['pg_codes'], ['42501'])
        lab.request.return_value = 200, {'errors': [{
            'message': 'Unknown argument', 'extensions': {'code': 'GRAPHQL_VALIDATION_FAILED'}}],
            'data': {'createOneField': None}}, b'', 1
        with self.assertRaises(NativeRefusal):
            authority.metadata_change(lab, 'owner', 'object')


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