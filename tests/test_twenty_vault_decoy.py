"""Focused regressions for the Twenty Vault/decoy qualifier."""
import base64
import unittest
from unittest.mock import Mock, patch

from tools import qualify_twenty_vault_decoy as vault
from tools.qualify_twenty_principals import NativeRefusal


class DecoyTests(unittest.TestCase):
    def test_decoy_retirement_requires_container_network_and_volume_absence(self):
        decoy = {'container': 'c', 'control': 'k', 'network': 'n',
                 'volume': 'v', 'instance': 'i'}
        def absent(*args, **kwargs):
            if 'inspect' in args and ('volume' in args or 'network' in args):
                return Mock(returncode=1, stdout='', stderr='missing')
            return Mock(returncode=0, stdout='', stderr='')
        with patch.object(vault, 'command', side_effect=absent):
            vault.retire_decoy(decoy)
        def present(*args, **kwargs):
            return Mock(returncode=0, stdout='', stderr='')
        with patch.object(vault, 'command', side_effect=present):
            with self.assertRaises(NativeRefusal):
                vault.retire_decoy(decoy)


class VaultTests(unittest.TestCase):
    def test_encrypt_returns_the_native_ciphertext(self):
        client = Mock()
        client.call.return_value = 200, {'data': {'ciphertext': 'vault:v1:abc'}}, 1
        self.assertEqual(vault.encrypt(client, 'config_a', b'secret'), 'vault:v1:abc')

    def test_decrypt_returns_exact_plaintext_or_a_denial(self):
        client = Mock()
        client.call.return_value = 200, {
            'data': {'plaintext': base64.b64encode(b'secret').decode()}}, 1
        self.assertEqual(vault.decrypt(client, 'config_a', 'vault:v1:abc'),
                         (200, b'secret'))
        client.call.return_value = 403, {'errors': ['permission denied']}, 1
        self.assertEqual(vault.decrypt(client, 'config_a', 'vault:v1:abc'),
                         (403, None))

    def test_exact_company_rejects_a_different_record(self):
        lab = Mock()
        company = {'id': 'company', 'name': 'Opaque reference'}
        lab.rest.return_value = 200, {'data': {'company': company}}
        self.assertEqual(vault.exact_company(lab, 'session', company), company)
        lab.rest.return_value = 200, {'data': {'company': {
            'id': 'other', 'name': 'Opaque reference'}}}
        with self.assertRaises(NativeRefusal):
            vault.exact_company(lab, 'session', company)


if __name__ == '__main__':
    unittest.main()