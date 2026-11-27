from hashlib import sha256
from subprocess import TimeoutExpired
import time
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import digest
from chakravyuh.router import RouterFailure
from chakravyuh.sessions import Denied
from tools.twenty_guarded_routing import TwentySessions, public_world_links
from tools.twenty_response_probe import ROUTING_ADMISSION_DOMAIN


class TwentyRoutingTests(unittest.TestCase):
    def test_public_links_stay_in_the_routed_view(self):
        prefix = '/worlds/w-example'
        self.assertEqual(public_world_links({
            'links': [prefix + '/people', prefix + '-other/people'],
            'data': {'project': prefix + '/projects/0', 'domain': 'example.invalid'},
        }, prefix), {
            'links': ['/workspace/people', prefix + '-other/people'],
            'data': {'project': '/workspace/projects/0', 'domain': 'example.invalid'},
        })

    def test_admission_rechecks_the_live_signed_session_and_rejects_replay(self):
        signer = Ed25519PrivateKey.generate()
        origin = {'id': 'origin'}
        company = {'id': 'company', 'name': 'Synthetic control'}
        response = Mock(origin=origin, enrollment={'workspace_id': 'workspace', 'company': company},
                        response_keys={'business': signer})
        response.current_origin.return_value = origin
        sessions = TwentySessions(response, (('a' * 32, 'member-a'), ('b' * 32, 'member-b')))

        def receive(role, command, *, request):
            self.assertEqual((role, command), ('business', 'routing-admission'))
            return sign({'workspace': 'workspace', 'origin_sha256': digest(origin), 'nonce': request['nonce'],
                         'session_sha256': sha256(request['token'].encode()).hexdigest(), 'record': company,
                         'member_id': 'member-a',
                         'recorded_ns': time.time_ns()}, signer, ROUTING_ADMISSION_DOMAIN)

        response.native_call.side_effect = receive
        with self.assertRaises(Denied):
            with sessions.guard('c' * 32):
                self.fail('unlisted session admitted')
        response.native_call.assert_not_called()
        with sessions.guard('a' * 32) as subject:
            self.assertEqual(subject['family'], sessions.families[sessions.fingerprint('a' * 32)]['family'])
            first = sessions.active.receipt
        response.native_call.side_effect = None
        response.native_call.return_value = first
        with self.assertRaisesRegex(RouterFailure, 'current request'):
            with sessions.guard('a' * 32):
                self.fail('replayed native receipt admitted')
        response.native_call.side_effect = receive
        with self.assertRaisesRegex(RouterFailure, 'current request'):
            with sessions.guard('b' * 32):
                self.fail('different native Member admitted')

    def test_origin_drift_blocks_transfer_or_admission(self):
        response = Mock(origin={'id': 'signed-origin'})
        sessions = TwentySessions(response, (('a' * 32, 'member-a'), ('b' * 32, 'member-b')))
        response.current_origin.return_value = {'id': 'changed-origin'}
        with self.assertRaises(RouterFailure):
            with sessions.guard('a' * 32):
                self.fail('client admitted on replaced origin')
        response.native_call.assert_not_called()

        response.current_origin.side_effect = [response.origin, {'id': 'changed-origin'}]
        with self.assertRaises(RouterFailure):
            with sessions.guard('a' * 32):
                self.fail('client admitted during origin drift')
        response.native_call.assert_called_once()
        self.assertFalse(sessions.receipts)

    def test_native_timeout_fails_closed(self):
        response = Mock(origin={'id': 'signed-origin'})
        response.current_origin.return_value = response.origin
        response.native_call.side_effect = TimeoutExpired('probe', 35)
        sessions = TwentySessions(response, (('a' * 32, 'member-a'), ('b' * 32, 'member-b')))
        with self.assertRaisesRegex(RouterFailure, 'admission unavailable'):
            with sessions.guard('a' * 32):
                self.fail('client admitted after a transport timeout')
        self.assertFalse(sessions.receipts)
