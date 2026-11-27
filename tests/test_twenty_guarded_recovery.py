from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh.evidence import digest
from tools.twenty_guarded_recovery import POSTGRES, destination_mounts, retire_source_signers, source_archive_binding, source_payload


class RecoveryBoundaryTests(unittest.TestCase):
    def test_restore_omits_only_the_instance_signing_key_rows(self):
        schema = b'12; 0 32 TABLE core signingKey postgres\n'
        signing = b'13; 0 32 TABLE DATA core signingKey postgres\n'
        data = b'14; 0 33 TABLE DATA core apiKey postgres\n15; 0 34 TABLE DATA other signingKey postgres\n'
        self.assertEqual(retire_source_signers(schema + signing + data), schema + b';' + signing + data)
        for archive in (schema + data, schema + signing + signing + data):
            with self.assertRaisesRegex(RuntimeError, 'exact native signing-key data'):
                retire_source_signers(archive)

    def test_source_archive_refuses_checkpoint_substitution(self):
        owner = Ed25519PrivateKey.generate().public_key()
        values = {'registration': {'value': 'registration'}, 'origin': {'value': 'origin'},
                  'trial': {'checkpoint': {'value': {'recorded_ns': 10}}},
                  'trust': {'keys': {'owner': owner.public_bytes_raw().hex()}}}
        expected = {name: digest(value) for name, value in values.items()}
        names = dict(zip(('registration.json', 'origin.json', 'credential-trial.json', 'owner-trust.json'), values))
        with patch('tools.twenty_guarded_recovery.private_json', side_effect=lambda path: values[names[path.name]]), \
                patch('tools.twenty_guarded_recovery.verify_response', return_value=True) as verify:
            self.assertEqual(source_archive_binding(Path('archive'), expected, owner)[2], values['trial'])
            verify.reset_mock()
            values['trial'] = {'checkpoint': {'value': {'recorded_ns': 11}}}
            with self.assertRaisesRegex(RuntimeError, 'source archive differs'):
                source_archive_binding(Path('archive'), expected, owner)
            verify.assert_not_called()

    def test_import_target_refuses_source_mount_before_writes(self):
        volume_name = 'source-data'
        binding = {'id': 'destination-db', 'mounts': [('volume', volume_name, POSTGRES, True)]}
        state = {'services': {'db': {'id': binding['id'], 'binding_sha256': digest(binding)}}}
        engine = Mock()
        engine.inspect.return_value = {'State': {'Running': True}}
        with patch('tools.twenty_guarded_recovery.docker.binding', return_value=binding), \
                patch('tools.twenty_guarded_recovery.bound_storage') as native:
            with self.assertRaisesRegex(RuntimeError, 'source or shared volume'):
                destination_mounts({}, state, {volume_name}, engine=engine)
            native.assert_not_called()

    def test_source_db_foreign_consumer_blocks_before_writer_stop(self):
        components = [{'id': role, 'binding': {'id': role}} for role in
                      ('server', 'worker', 'db', 'server-local-data', 'db-data')]
        components[2]['binding']['mounts'] = [['volume', 'db-data', POSTGRES, True]]
        with patch('tools.twenty_guarded_recovery.bind_workload', return_value=True), \
                patch('tools.twenty_guarded_recovery.bound_storage', side_effect=[None, RuntimeError('foreign')]), \
                patch('tools.twenty_guarded_recovery.run') as run_command, \
                patch('tools.twenty_guarded_recovery.docker.Engine'):
            with self.assertRaisesRegex(RuntimeError, 'foreign'):
                source_payload({}, {'components': components}, Path('staging'))
            run_command.assert_not_called()
