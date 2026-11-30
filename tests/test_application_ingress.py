"""Decision contract checks for the opted-in Twenty ingress profile."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.evidence import canonical
from runtime.twenty_ingress import NativeIngressJournal


class ApplicationIngressTests(unittest.TestCase):
    def setUp(self):
        self.pepper = b'a' * 32
        self.token = 'fixture-only-credential-of-sufficient-length'
        self.key = Ed25519PrivateKey.generate()
        self.a, self.b = uuid.uuid4().hex, uuid.uuid4().hex
        self.binding = {
            'schema': 'application-ingress-binding-v1', 'enabled': True,
            'deployment': uuid.uuid4().hex, 'incident': uuid.uuid4().hex,
            'company': str(uuid.uuid4()), 'workspace': str(uuid.uuid4()),
            'peer_certificates': {'1' * 64: self.a, '2' * 64: self.b},
            'credentials': {ingress.fingerprint(self.pepper, token): {
                'native_id': str(uuid.uuid4()), 'workload': role,
                'expires_at': (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            } for token, role in ((self.token, self.a), ('different-fixture-key-value', self.b))},
        }
        self.path = '/check/rest/companies/' + self.binding['company']
        self.policy, self.journal = Mock(), Mock()
        self.xfcc = ['Hash=' + '1' * 64]

    def signed(self):
        return {'value': self.binding, 'signature': self.key.sign(
            ingress.BINDING_DOMAIN + canonical(self.binding)).hex()}

    def invoke(self, *, path=None, headers=None):
        return ingress.record_decision(
            self.binding, self.pepper, self.xfcc,
            headers if headers is not None else ['Bearer ' + self.token], path or self.path,
            self.policy, self.journal,
        )

    def test_signed_binding_rejects_tampering_and_duplicate_native_principal(self):
        signed = self.signed()
        self.assertEqual(ingress.read_binding(signed, self.key.public_key(), self.pepper),
                         self.binding)
        entries = list(self.binding['credentials'].values())
        entries[1]['native_id'] = entries[0]['native_id']
        with self.assertRaises(InvalidSignature):
            ingress.read_binding(signed, self.key.public_key(), self.pepper)
        with self.assertRaises(ingress.BindingDenied):
            ingress.read_binding(self.signed(), self.key.public_key(), self.pepper)

    def test_real_peer_mismatch_is_signed_with_no_plaintext_key_or_fingerprint(self):
        self.xfcc = ['Hash=' + '2' * 64]
        self.policy.decide.return_value = False
        allowed, correlation = self.invoke()
        self.assertFalse(allowed)
        event, = self.journal.append.call_args.args
        self.assertEqual(event['event_id'], correlation)
        self.assertTrue(ingress.validate_decision({
            'sequence': 1, 'previous': '0' * 64, 'decision': event,
        }))
        raw = canonical(event)
        for secret in (self.token, ingress.fingerprint(self.pepper, self.token), '2' * 64):
            self.assertNotIn(secret.encode(), raw)

    def test_rejects_aliases_ambiguous_and_unenrolled_context_before_policy(self):
        attempts = (
            {'path': self.path + '?x=1'},
            {'headers': []},
            {'headers': ['Bearer ' + self.token] * 2},
            {'headers': ['Bearer ' + 'q' * 45]},
        )
        for kwargs in attempts:
            with self.subTest(kwargs=kwargs), self.assertRaises(ingress.BindingDenied):
                self.invoke(**kwargs)
        self.policy.decide.assert_not_called()
        self.journal.append.assert_not_called()

    def test_policy_disagreement_fails_closed_before_signing(self):
        self.policy.decide.return_value = False
        with self.assertRaises(RuntimeError):
            self.invoke()
        self.journal.append.assert_not_called()

    def test_current_policy_can_allow_exact_read_but_retirement_blocks_it(self):
        self.policy.decide.return_value = True
        self.assertTrue(self.invoke()[0])
        self.binding['enabled'] = False
        with self.assertRaises(ingress.BindingDenied):
            self.invoke()
        self.policy.decide.assert_called_once()

    def test_assigned_native_credential_independently_refused_for_other_company(self):
        first, second = self.binding['credentials'].values()
        other = str(uuid.uuid4())
        self.binding.update(schema='twenty-task-binding-v1', tasks={
            key['native_id']: dict(id=uuid.uuid4().hex, company=company, expires_ns=2**62)
            for key, company in ((first, self.binding['company']), (second, other))
        })
        ingress.read_binding(self.signed(), self.key.public_key(), self.pepper)
        self.policy.decide.return_value = False
        self.assertFalse(self.invoke(path='/check/rest/companies/' + other)[0])
        event, = self.journal.append.call_args.args
        self.assertEqual((event['verdict'], event['presented_workload'], event['enrolled_workload']),
                         ('outside_task', self.a, self.a))
        self.assertEqual(event['resource'], other)
        self.assertEqual(event['credential'], first['native_id'])
        self.policy.decide.return_value = True
        with self.assertRaises(RuntimeError):
            self.invoke(path='/check/rest/companies/' + other)
        self.binding['tasks'][first['native_id']]['expires_ns'] = 1
        with self.assertRaises(RuntimeError):
            self.invoke()
        self.binding['tasks'][second['native_id']]['company'] = self.binding['company']
        with self.assertRaises(ingress.BindingDenied):
            ingress.read_binding(self.signed(), self.key.public_key(), self.pepper)

    def test_native_wal_preserves_durable_signed_chain_and_legacy_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / 'native.sqlite'
            second = Path(directory) / 'retained.sqlite'
            native = NativeIngressJournal(first, self.key)
            retained = ingress.IngressJournal(second, self.key)
            with native._connection() as connection:
                self.assertEqual(connection.execute('PRAGMA synchronous').fetchone()[0], 3)
                self.assertEqual(connection.execute('PRAGMA journal_mode').fetchone()[0], 'wal')
                native.append({'result': 'one'})
                native.append({'result': 'two'})
                self.assertEqual(len(NativeIngressJournal(first, self.key).entries()), 2)
            with retained._connection() as connection:
                self.assertEqual(connection.execute('PRAGMA journal_mode').fetchone()[0], 'delete')
