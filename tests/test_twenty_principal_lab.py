import os
import unittest
from unittest.mock import Mock, patch

from tools.qualify_twenty_principals import NativeRefusal, TwentyPrincipalLab
from tools.twenty_principal_lab import compose_environment, fixture_settings


class TwentyPrincipalLabTests(unittest.TestCase):
    def test_owner_compose_excludes_ambient_deployment_authority(self):
        ambient = {'PG_DATABASE_PASSWORD': 'ambient', 'COMPOSE_FILE': '/other/project',
                   'DOCKER_CONTEXT': 'another-daemon', 'DOCKER_HOST': 'tcp://another-daemon',
                   'TWENTY_LAB_TEST_UNRELATED': 'retained'}
        with patch.dict(os.environ, ambient):
            environment = compose_environment(b'PASSWORD: ${PG_DATABASE_PASSWORD:-default}')
        self.assertFalse({'PG_DATABASE_PASSWORD', 'COMPOSE_FILE', 'DOCKER_CONTEXT',
                          'DOCKER_HOST'}.intersection(environment))
        self.assertEqual(environment['TWENTY_LAB_TEST_UNRELATED'], 'retained')

    def test_short_file_lifetime_applies_to_both_native_processes(self):
        self.assertEqual(fixture_settings(23035, 20), {
            'SERVER_URL': 'http://127.0.0.1:23035', 'FILE_TOKEN_EXPIRES_IN': '20s'})
        self.assertEqual(fixture_settings(23035), {'SERVER_URL': 'http://127.0.0.1:23035'})
        for lifetime in (4, 121):
            with self.subTest(lifetime=lifetime):
                with self.assertRaises(ValueError):
                    fixture_settings(23035, lifetime)

    def test_metadata_refusal_requires_authorization_denial_and_no_data(self):
        refused = {'extensions': {'code': 'FORBIDDEN'}}
        cases = [
            (200, {'errors': [refused], 'data': {'apiKey': None}}, True),
            (403, {'message': 'Forbidden'}, True),
            (200, {'errors': [{'extensions': {'code': 'GRAPHQL_VALIDATION_FAILED'}}]}, False),
            (200, {'errors': [refused], 'data': {'apiKey': {'id': 'readable'}}}, False),
            (200, {'data': {'apiKey': None}}, False),
            (503, None, False),
        ]
        for status, body, accepted in cases:
            with self.subTest(status=status, body=body):
                lab = TwentyPrincipalLab.__new__(TwentyPrincipalLab)
                lab.request = Mock(return_value=(status, body, b'', 1))
                lab.step = Mock()
                if accepted:
                    self.assertIsNone(lab.metadata('apiKey', 'query', expect_denied=True))
                else:
                    with self.assertRaises(NativeRefusal):
                        lab.metadata('apiKey', 'query', expect_denied=True)
                lab.step.assert_called_once()
