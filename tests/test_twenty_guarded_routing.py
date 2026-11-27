from hashlib import sha256
import time
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from chakravyuh.router import RouterFailure
from chakravyuh.sessions import Denied
from tools.twenty_guarded_routing import TwentySessions
from tools.twenty_response_probe import ROUTING_ADMISSION_DOMAIN


class TwentyRoutingTests(unittest.TestCase):
    def test_admission_rechecks_the_live_signed_session_and_rejects_replay(self):
        signer = Ed25519PrivateKey.generate()
        origin = {'id': 'origin'}
        company = {'id': 'company', 'name': 'Synthetic control'}
        response = Mock(origin=origin, enrollment={'workspace_id': 'workspace', 'company': company},
                        response_keys={'business': signer})
        sessions = TwentySessions(response, ('a' * 32, 'b' * 32))

        def receive(role, command, *, request):
            self.assertEqual((role, command), ('business', 'routing-admission'))
            return sign({'workspace': 'workspace', 'origin_sha256': digest(origin), 'nonce': request['nonce'],
                         'session_sha256': sha256(request['token'].encode()).hexdigest(), 'record': company,
                         'recorded_ns': time.time_ns()}, signer, ROUTING_ADMISSION_DOMAIN)

        response.native_call.side_effect = receive
        with self.assertRaises(Denied):
            with sessions.guard('c' * 32):
                self.fail('unlisted session admitted')
        response.native_call.assert_not_called()
        with sessions.guard('a' * 32) as subject:
            self.assertEqual(subject['family'], sessions.families[sessions.fingerprint('a' * 32)])
            first = sessions.active.receipt
        response.native_call.side_effect = None
        response.native_call.return_value = first
        with self.assertRaisesRegex(RouterFailure, 'current request'):
            with sessions.guard('a' * 32):
                self.fail('replayed native receipt admitted')
