"""Authority and observation regressions for the Paperless document policy."""

from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import paperless_policy as p
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from chakravyuh.response_broker import BrokerDenied
from runtime.paperless_document_role import patch_acl, read_sample
from tools.qualify_paperless_broker import OwnerOrigin, document


class PaperlessBrokerTests(unittest.TestCase):
    def setUp(self):
        self.signers = {name: Ed25519PrivateKey.generate()
                        for name in ('owner', 'operator', 'broker', 'writer', 'verifier')}
        self.keys = {name: key.public_key() for name, key in self.signers.items()}
        self.binding = {
            'target': {'document_id': 1, 'original_sha256': 'a' * 64, 'original_bytes': 57},
            'sibling': {'document_id': 2, 'original_sha256': 'b' * 64, 'original_bytes': 63},
            'subject': 11,
            'original_acl': {'view': {'users': [11, 12], 'groups': [21]},
                             'change': {'users': [12], 'groups': [21]}},
        }
        self.now = 10 * p.NANOSECOND

    def reads(self, restricted=False):
        result = {}
        for label in p.READ_KEYS:
            if label == 'subject_target' and restricted:
                result[label] = {'metadata_status': 404, 'original_status': 404, 'metadata_exact': False,
                                 'file_sha256': None, 'target_bytes': 0}
            else:
                expected = self.binding[label.split('_')[1]]
                result[label] = {'metadata_status': 200, 'original_status': 200, 'metadata_exact': True,
                                 'file_sha256': expected['original_sha256'], 'target_bytes': expected['original_bytes']}
        return result

    def material(self, *, action=p.RESTRICT, restriction=None):
        grant = sign({'policy': p.POLICY_ID, 'action': action, 'binding_sha256': digest(self.binding),
                      'authority_sha256': p.authority_identity(self.keys), 'broker_epoch': '2' * 32,
                      'writer_epoch': '3' * 32, 'starts_ns': self.now - 2 * p.NANOSECOND,
                      'expires_ns': self.now + 25 * p.NANOSECOND, 'restriction': restriction},
                     self.signers['owner'], p.GRANT)
        probe = sign({'grant_id': digest(grant), 'observed_ns': self.now - p.NANOSECOND,
                      'reads': self.reads(restricted=action == p.RESTORE)}, self.signers['verifier'], p.PREFLIGHT)
        intent = {'action': action, 'binding_sha256': digest(self.binding),
                  'grant_id': digest(grant), 'preflight_id': digest(probe)}
        return intent, grant, probe

    def test_acl_changes_only_exact_direct_view_grant(self):
        original = self.binding['original_acl']
        first, restricted = p.acl_transition(original, 11, p.RESTRICT)
        self.assertEqual(first, original)
        self.assertEqual(restricted, {'view': {'users': [12], 'groups': [21]}, 'change': original['change']})
        self.assertEqual(p.acl_transition(first, 11, p.RESTORE), (restricted, original))
        with self.assertRaises(BrokerDenied):
            p.acl_transition(original, 12, p.RESTRICT)

    def test_owner_signature_binds_all_roles_and_original_reads(self):
        intent, grant, proof = self.material()
        self.assertEqual(p.authority(intent, grant, proof, self.keys, self.binding, self.now)['action'], p.RESTRICT)
        different = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(BrokerDenied):
            p.authority(intent, grant, proof, self.keys | {'operator': different}, self.binding, self.now)
        with self.assertRaises(BrokerDenied):
            p.authority(intent, grant, proof, self.keys, self.binding | {'subject': 12}, self.now)
        with self.assertRaises(BrokerDenied):
            p.authority(intent, grant, proof, self.keys, self.binding, self.now + 26 * p.NANOSECOND)

    def test_broker_does_not_dispatch_before_approval_or_restore_without_verified_restriction(self):
        clock, transport = Mock(), Mock()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scope = root / '.local' / 'test'
            scope.parent.mkdir(mode=0o700)
            scope.mkdir(mode=0o700)
            with patch('chakravyuh.backup_store.runtime.ROOT', root):
                broker = p.DocumentBroker(scope / 'broker.sqlite', binding=self.binding,
                                          key=self.signers['broker'], keys=self.keys, clock=clock,
                                          transport=transport, now_ns=lambda: self.now)
                self.addCleanup(broker.db.close)
                intent, grant, proof = self.material()
                broker.ingest(grant)
                broker.ingest(proof)
                normal = broker.propose(intent)
                self.assertEqual(normal['state'], 'awaiting_approval')
                self.assertEqual(broker.execute(normal['request_id']), normal)
                restore, signed, preflight = self.material(action=p.RESTORE, restriction=normal['request_id'])
                broker.ingest(signed)
                broker.ingest(preflight)
                self.assertEqual(broker.propose(restore)['state'], 'denied')
                transport.dispatch.assert_not_called()

    def test_denial_and_sibling_positive_control_are_both_required(self):
        reads = self.reads(restricted=True)
        self.assertTrue(p.reads_match(reads, self.binding, restricted=True))
        reads['subject_target']['target_bytes'] = 1
        self.assertFalse(p.reads_match(reads, self.binding, restricted=True))
        reads = self.reads(restricted=True)
        reads['subject_sibling']['original_status'] = 404
        self.assertFalse(p.reads_match(reads, self.binding, restricted=True))

    def test_native_denial_refuses_non_error_document_bytes(self):
        document = {'document_id': 1, 'document_title': 'Synthetic target'}
        denied = (404, {'detail': 'Not found.'}, b'{"detail":"Not found."}', 1)
        with patch('runtime.paperless_document_role.request', side_effect=[denied, denied]):
            self.assertEqual(read_sample('fixture', document)['target_bytes'], 0)
        forbidden = (403, None, b'Insufficient permissions', 1)
        not_found = (404, {'detail': 'No Document matches the given query.'},
                     b'{"detail":"No Document matches the given query."}', 1)
        with patch('runtime.paperless_document_role.request', side_effect=[not_found, forbidden]):
            self.assertEqual(read_sample('fixture', document)['target_bytes'], 0)
        altered = (403, None, b'Insufficient permissions and protected bytes', 1)
        with patch('runtime.paperless_document_role.request', side_effect=[denied, altered]):
            self.assertGreater(read_sample('fixture', document)['target_bytes'], 0)
        duplicate = (404, {'detail': 'Not found.'}, b'{"detail":"protected bytes","detail":"Not found."}', 1)
        with patch('runtime.paperless_document_role.request', side_effect=[duplicate, forbidden]):
            self.assertGreater(read_sample('fixture', document)['target_bytes'], 0)
        leaked = (404, None, b'%PDF-1.3 protected bytes', 1)
        with patch('runtime.paperless_document_role.request', side_effect=[denied, leaked]):
            sample = read_sample('fixture', document)
        self.assertEqual(sample['file_sha256'], sha256(leaked[2]).hexdigest())
        self.assertGreater(sample['target_bytes'], 0)

    def test_live_dispatch_authorization_rechecks_after_connect(self):
        target = {'document_id': 1}
        with patch('runtime.paperless_document_role.HTTPConnection') as factory:
            connection = factory.return_value

            def authorization():
                connection.connect.assert_called_once_with()
                connection.request.assert_not_called()
                raise BrokerDenied('expired at connection')

            with self.assertRaises(BrokerDenied):
                patch_acl('fixture', target, [12], authorization)
            connection.request.assert_not_called()
            connection.close.assert_called_once_with()

    def test_substituted_profile_port_cannot_receive_any_credentials(self):
        app = Mock(profile={'origin': 'http://127.0.0.1:23021'})
        app.refresh.return_value = [{'service': 'webserver', 'id': 'a' * 64}]
        published = '[{"8000/tcp":[{"HostIp":"127.0.0.1","HostPort":"23020"}]},' \
                    '{"8000/tcp":[{"HostIp":"127.0.0.1","HostPort":"23020"}]}]'
        with (patch('tools.qualify_paperless_broker.docker', side_effect=['net:[1]', published]),
              patch('tools.qualify_paperless_broker.request') as native):
            origin = OwnerOrigin(app)
            with self.assertRaisesRegex(RuntimeError, 'loopback publication'):
                origin.request('GET', '/api/documents/1/', token='private-value')
        native.assert_not_called()
        app.renew.assert_not_called()

    def test_unresolved_upload_remains_in_cleanup_inventory(self):
        origin, attempt = Mock(), Mock()
        task = '12345678-1234-1234-1234-123456789abc'
        origin.app.upload.return_value = (200, task, 1)
        origin.request.return_value = (503, {}, b'', 1)
        assets = {'documents': {}, 'users': {}, 'pending': {}}
        with self.assertRaisesRegex(RuntimeError, 'ingestion task query failed'):
            document(origin, 'owner', assets, 'target', attempt)
        self.assertEqual(assets['pending']['target']['task_id'], task)
        self.assertEqual(assets['documents'], {})
        self.assertEqual(attempt.update.call_args.kwargs['setup_resources'], assets)
