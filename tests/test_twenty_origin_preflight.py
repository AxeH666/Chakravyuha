import json
from unittest import TestCase
from unittest.mock import Mock, patch

from chakravyuh.runtime import ROOT
from tools.inspect_twenty_response_origin import reconcile
from tools.twenty_ingress_lab import verify_origin


class TwentyOriginPreflightTests(TestCase):
    def test_different_origin_refused_using_pinned_trial(self):
        index = ROOT / 'docs/evidence/twenty-credential-response-qualification.json'
        trials = json.loads(index.read_bytes())['native_trials']
        grant = trials[0]['signed_trial']['grant']['value']
        enrollment = {'deployment': {'deployment_id': grant['deployment']}, 'workspace_id': grant['workspace']}
        with patch('tools.inspect_twenty_response_origin.private_json', return_value=trials[0]['owner_trust_pins']):
            with self.assertRaisesRegex(ValueError, 'different workspace or origin'):
                reconcile(trials, ROOT, enrollment, {'network': 'replaced'})

    def test_unexpected_label_match_refused_before_inspection(self):
        engine = Mock()
        engine.instances.return_value = ['replaced']
        enrollment = {'deployment': {}, 'native_bindings': []}
        with patch('tools.twenty_ingress_lab.docker.Engine', return_value=engine):
            with self.assertRaisesRegex(RuntimeError, 'pinned native identity'):
                verify_origin(enrollment, 'network', expected_ids={'server': 'original', 'db': 'original',
                                                                  'redis': 'original', 'worker': 'original'})
        engine.inspect.assert_not_called()
