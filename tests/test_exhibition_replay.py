"""Public replay must work without private state and reject modified evidence."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chakravyuh.exhibition_replay import EVIDENCE, replay


class ReplayTests(unittest.TestCase):
    def test_committed_replay_needs_no_process_or_network(self):
        with patch('subprocess.run', side_effect=AssertionError('process forbidden')), \
             patch('socket.socket', side_effect=AssertionError('network forbidden')):
            result = replay()
        self.assertEqual(result['mode'], 'RECORDED_EVIDENCE_REPLAY')
        self.assertFalse(result['fresh_inference'])
        self.assertFalse(result['native_execution'])
        self.assertEqual(result['signed_native_layers']['component_result'], 'PASS')
        self.assertEqual(result['signed_recorded_walkthrough']['integrity'], 'VERIFIED')
        self.assertIn('UNSIGNED', result['historical_openrouter_summary']['trust'])

    def test_tampered_signed_artifact_stops_replay(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in ('exhibition-pr2-seven-layers.json', 'exhibition-pr2-signing.pub'):
                shutil.copyfile(EVIDENCE / name, directory / name)
            path = directory / 'exhibition-pr2-seven-layers.json'
            value = json.loads(path.read_text())
            value['value']['layers'][0]['effect'] = False
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, 'unverified'):
                replay(directory)
