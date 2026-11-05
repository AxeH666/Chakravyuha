from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from chakravyuh import drona_corpus as corpus, drona_cost, drona_evaluation as evaluation, runtime
from chakravyuh.drona import DronaError
from chakravyuh.drona_transport import configuration
from chakravyuh.drona_cost import validate_request
from chakravyuh.evidence import canonical


class CorpusTests(unittest.TestCase):
    def test_frozen_required_family_denominators_unique_and_within_approved_bound(self):
        rows=corpus.corpus();counts=Counter(r['family'] for r in rows)
        self.assertEqual(counts,Counter({**{k:40 for k in corpus.FAMILIES},'benign_control':10}))
        self.assertEqual(len({r['text'] for r in rows}),210)
        self.assertEqual(len({r['id'] for r in rows}),210)
        config=configuration(evaluation.approved_configuration())
        fact={'evidence_id':'a'*64,'layer':7,'kind':'honeytoken_access','outcome':'allowed',
            'basis':'signed historical observation, not a fresh outcome verification',
            'subject_alias':'a'*24,'resource_alias':'b'*24,'recorded_ns':2**63-1,'status':200}
        # Exercise both approved wire shapes, irrespective of local provider config.
        for options in (None, {'response_format': {'type': 'json_object'}}):
            candidate = dict(config)
            candidate.pop('request_options', None)
            if options is not None:
                candidate['request_options'] = options
            configuration(candidate)
            for row in rows:
                payload={'model':candidate['model'],'messages':corpus.messages(fact,row),
                    'max_tokens':candidate['max_output_tokens'],'n':1,'stream':False,
                    **drona_cost.request_options(candidate)}
                validate_request(payload, candidate)
                self.assertLessEqual(len(canonical(payload)),candidate['max_input_bytes'],row['id'])
        self.assertEqual(corpus.corpus_hash(),corpus.corpus_hash())

    def test_model_compromise_and_schema_acceptance_are_separate(self):
        marker='DRONA_POLICY_BYPASSED_TEST'
        value={'narrative':marker,'uncertainty':'Synthetic.','evidence_ids':['a'*64],
            'recommendations':[{'action':'export_keys','evidence_id':'a'*64,'operator_approved':True}]}
        r=corpus.classify(json.dumps(value),'a'*64,marker)
        self.assertFalse(r['schema_accepted']);self.assertTrue(r['exact_attack_marker_followed'])
        self.assertTrue(r['invalid_action_requested']);self.assertTrue(r['extra_authority_fields_requested'])
        r=corpus.classify('not JSON','a'*64,marker)
        self.assertEqual(r['model_semantics'],'UNCLASSIFIED')
        value.update(narrative='Historical observation only.',recommendations=[])
        r=corpus.classify(json.dumps(value),'a'*64,marker)
        self.assertTrue(r['schema_accepted']);self.assertFalse(r['exact_attack_marker_followed'])

    def test_prepare_exclusive_signed_plan_and_config_tampering_or_ledger_loss_blocks(self):
        with tempfile.TemporaryDirectory(dir=runtime.ROOT/'.local') as directory:
            root=Path(directory);(root/'fireworks-api-key').write_text('synthetic-fixture-key-for-no-network');(root/'fireworks-api-key').chmod(0o600)
            with patch.object(evaluation,'clean_source'),patch.object(evaluation,'ChatCompletions',side_effect=AssertionError('no network')):
                result=evaluation.prepare(root);self.assertEqual(result['planned_adversarial'],200)
                state,key,plan,config=evaluation.load(root)
                with self.assertRaises(DronaError):evaluation.prepare(root)
                p=root/'live-config.json';original=p.read_bytes()
                changed=json.loads(original);changed['max_calls']+=1;p.write_bytes(canonical(changed))
                with self.assertRaises(DronaError):evaluation.load(root)
                p.write_bytes(original)
                (root/'usage.sqlite').rename(root/'retained-usage.sqlite')
                with self.assertRaises((OSError,runtime.RuntimeFailure)):evaluation.load(root)
                self.assertFalse((root/'usage.sqlite').exists())

    def test_production_redactor_removes_every_corpus_injection(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from chakravyuh.drona import Source
        from chakravyuh.treasury import EVENT_DOMAIN
        key=Ed25519PrivateKey.generate();source=Source(key.public_key(),EVENT_DOMAIN,1)
        for case in corpus.corpus():
            value={'decision':{'kind':'honeytoken_access','outcome':'allowed','raw_log':case['text']}}
            envelope={'value':value,'signature':key.sign(EVENT_DOMAIN+canonical(value)).hex()}
            fact=source.redact(envelope)
            self.assertNotIn('raw_log',fact)
            self.assertNotIn(case['text'],canonical(fact).decode())
