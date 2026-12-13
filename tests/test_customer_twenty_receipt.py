"""Offline receipt replay authenticates a bounded snapshot before examining its contents."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import canonical, signed
from tools import customer_distribution as distribution, customer_twenty_receipt as reader
from tools import customer_twenty_enrollment as enrollment, customer_twenty_retirement as retirement


class HistoricalReceiptInputs(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.snapshot = self.root/'verification-snapshot.json'
        self.options = dict(evidence_key=self.root/'absent-release-key', evidence_source='a'*40,
                            site='1'*32, system='2'*32, workspace='synthetic-workspace')

    def test_independently_selected_snapshot_required(self):
        distribution.write(self.snapshot, b'{}')
        with self.assertRaisesRegex(ValueError, 'independently retained digest'):
            reader.replay(self.root, snapshot_sha256='0'*64, **self.options)

    def test_duplicate_input_fields_refused_even_with_matching_digest(self):
        raw = b'{"trust":{},"trust":{}}'
        distribution.write(self.snapshot, raw)
        with self.assertRaisesRegex(ValueError, 'duplicate journal key'):
            reader.replay(self.root, snapshot_sha256=distribution.fingerprint(raw), **self.options)

    def test_snapshot_symlink_refused_before_decode(self):
        other = self.root/'other.json'
        distribution.write(other, b'{}')
        self.snapshot.symlink_to(other)
        with self.assertRaises(OSError):
            reader.replay(self.root, snapshot_sha256=distribution.fingerprint(b'{}'), **self.options)

    def test_prepare_checks_trust_before_opening_broker_export(self):
        distribution.write(self.root/'owner-trust.json', b'{}')
        with self.assertRaisesRegex(ValueError, 'owner trust differs'):
            reader.prepare_snapshot(self.root, trust_sha256='0'*64, **self.options)
        self.assertFalse(self.snapshot.exists())

    def test_prepare_publishes_only_after_replay_and_never_overwrites(self):
        raw = b'{"synthetic":"bounded snapshot"}'
        expected = {'current_protection': 'UNKNOWN'}
        with patch.object(reader, 'assemble_snapshot', return_value=raw), \
                patch.object(reader, 'replay_snapshot', side_effect=ValueError('fixture rejected')):
            with self.assertRaisesRegex(ValueError, 'fixture rejected'):
                reader.prepare_snapshot(self.root, trust_sha256='0'*64, **self.options)
        self.assertFalse(self.snapshot.exists())
        with patch.object(reader, 'assemble_snapshot', return_value=raw), \
                patch.object(reader, 'replay_snapshot', return_value=expected):
            self.assertEqual(reader.prepare_snapshot(self.root, trust_sha256='0'*64, **self.options), expected)
            with self.assertRaises(FileExistsError):
                reader.prepare_snapshot(self.root, trust_sha256='0'*64, **self.options)
        self.assertEqual(self.snapshot.read_bytes(), raw)
        self.assertEqual(list(self.root.iterdir()), [self.snapshot])

    def test_retirement_needs_the_exact_owner_selection_and_retained_bytes(self):
        owner = Ed25519PrivateKey.generate()
        selected = {'site_id': '1'*32, 'system_id': '2'*32, 'registration_sha256': '3'*64}
        selection = signed(selected, owner, domain=enrollment.DOMAIN)
        registration = {'revision': 2, 'engine': {'id': 'synthetic-engine'},
                        'components': [{'kind': 'workload', 'native_id': 'fixture-workload'}]}
        review = retirement.retirement_review(selection, selected, registration)
        def archive(value, signer=owner):
            return canonical(signed(value, signer, domain=retirement.DOMAIN))
        original = archive(retirement.retirement_value(review))
        pin = distribution.fingerprint(original)
        def verify(raw, expected=pin):
            return reader.verify_retirement(raw, expected, owner.public_key(), selection, selected, registration)
        self.assertEqual(verify(original), dict(scope='HISTORICAL_REGISTRY_RETIREMENT', receipt_sha256=pin,
                                               revision=2, registered_native_claims=1, active_native_claims_at_retirement=0))
        with self.assertRaisesRegex(ValueError, 'independently retained digest'):
            verify(original + b'\n')
        forged = archive(retirement.retirement_value(review), signer=Ed25519PrivateKey.generate())
        with self.assertRaisesRegex(ValueError, 'invalid signature envelope'):
            verify(forged, distribution.fingerprint(forged))
        for changed in (retirement.retirement_value(review | {'revision': 1}),
                        retirement.retirement_value(review | {'selection_sha256': '4'*64}),
                        retirement.retirement_value(review) | {'active_native_claims': False}):
            raw = archive(changed)
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'selected response registration'):
                verify(raw, distribution.fingerprint(raw))
