import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from tools.twenty_guarded_pressure import verified_readback
from tools.twenty_response_probe import PRESSURE_READBACK_DOMAIN


class PressureReadbackTests(unittest.TestCase):
    def test_signed_readback_must_follow_and_match_the_exact_response_checkpoint(self):
        key = Ed25519PrivateKey.generate()
        grant = {'workspace': 'workspace', 'origin_sha256': 'a' * 64, 'sibling': 'sibling'}
        checkpoint = {'value': {'recorded_ns': 100, 'head': 'b' * 64}}
        trial = {'grant': {'value': grant}, 'checkpoint': checkpoint}
        effects = [{'id': str(index)} for index in range(8)]
        readback = {'schema': 'twenty-pressure-readback-v1', 'workspace': grant['workspace'],
                    'origin_sha256': grant['origin_sha256'], 'registration_sha256': 'c' * 64,
                    'checkpoint_sha256': digest(checkpoint), 'credential': grant['sibling'],
                    'effects_sha256': digest(effects), 'count': 8, 'recorded_ns': 110}

        def check(value):
            return verified_readback(sign(value, key, PRESSURE_READBACK_DOMAIN), key.public_key(),
                                     trial, 'c' * 64, effects, 120)

        self.assertTrue(check(readback))
        self.assertFalse(check(readback | {'recorded_ns': 99}))
        self.assertFalse(check(readback | {'checkpoint_sha256': 'd' * 64}))
