"""Arithmetic/fault isolation only; synthetic rows are never native acceptance."""
import copy
import unittest

from chakravyuh.acceptance import load_contract
from chakravyuh.quantitative import evaluate, quantiles


def clock(seconds=1):
    return {'kind':'monotonic_ns','observer':'one-process','start':1000,'end':1000+int(seconds*1e9)}


def cohort(count=100, **values):
    return {'source':'revision-a','environment':'host-a','planned_ids':[str(i) for i in range(count)],
            'rows':[dict(trial_id=str(i),source='revision-a',environment='host-a',**copy.deepcopy(values)) for i in range(count)]}


class QuantitativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.contract=load_contract()
    def result(self,metric,c): return evaluate(metric,c,self.contract)['calculation_status']
    def test_nearest_rank_is_not_interpolated(self):
        self.assertEqual(quantiles(list(range(1,101)))['p95'],95)
        self.assertEqual(quantiles([1,2,100])['p95'],100)
    def test_missing_duplicate_and_unplanned_trials_fail(self):
        c=cohort(contained=True,clock=clock())
        for change in ('missing','duplicate','unplanned'):
            bad=copy.deepcopy(c)
            if change=='missing':bad['rows'].pop()
            elif change=='duplicate':bad['rows'][-1]=copy.deepcopy(bad['rows'][0])
            else:bad['rows'][-1]['trial_id']='extra'
            self.assertEqual(self.result('G01',bad),'FAIL')
    def test_zero_denominator_never_passes(self):self.assertEqual(self.result('G14',cohort(0)),'FAIL')
    def test_mixed_hardware_or_source_never_pools(self):
        for field in ('environment','source'):
            c=cohort(contained=True,clock=clock());c['rows'][50][field]='other'
            self.assertEqual(self.result('G01',c),'FAIL')
    def test_nonmonotonic_clock_fails(self):
        c=cohort(contained=True,clock=clock());c['rows'][0]['clock']['end']=0
        self.assertEqual(self.result('G01',c),'FAIL')
    def test_clock_boolean_and_mixed_observer_fail(self):
        for field,value in (('start',True),('observer','other')):
            c=cohort(contained=True,clock=clock());c['rows'][0]['clock'][field]=value
            self.assertEqual(self.result('G01',c),'FAIL')
    def test_maximum_and_p95_are_both_enforced(self):
        c=cohort(contained=True,clock=clock());c['rows'][-1]['clock']=clock(16)
        self.assertEqual(self.result('G01',c),'FAIL')
        c=cohort(contained=True,clock=clock(6));self.assertEqual(self.result('G01',c),'FAIL')
    def test_timeout_is_not_removed_from_latency_denominator(self):
        c=cohort(contained=True,clock=clock());c['rows'][-1].pop('clock');c['rows'][-1]['timeout']=True
        r=evaluate('G01',c,self.contract);self.assertEqual(r['calculation_status'],'FAIL');self.assertEqual(r['observed'],100)
    def test_remote_process_must_still_be_running(self):
        c=cohort(post_denied=True,remote_running=True);self.assertEqual(self.result('G05',c),'PASS')
        c['rows'][0]['remote_running']=False;self.assertEqual(self.result('G05',c),'FAIL')
    def test_denial_with_secret_body_fails_and_authorized_exposure_is_separate(self):
        c=cohort(1,unauthorized_bytes=0,authorized_bytes=99,scan_scope='whole_output',oracle_verified=True)
        self.assertEqual(self.result('G07',c),'PASS');c['rows'][0]['unauthorized_bytes']=1
        self.assertEqual(self.result('G07',c),'FAIL')
    def test_partial_bytes_cannot_claim_zero(self):
        c=cohort(1,unauthorized_bytes=0,authorized_bytes=0,scan_scope='record_fields',oracle_verified=True)
        self.assertEqual(self.result('G07',c),'FAIL')
    def test_missing_vault_audit_is_not_zero_success(self):
        self.assertEqual(self.result('G08',cohort(1,unauthorized_success=False)),'FAIL')
    def test_one_tamper_class_repeated_is_not_complete(self):
        self.assertEqual(self.result('G10',cohort(100,detected=True,target_class='ciphertext',mutation='modify')),'FAIL')
    def test_local_backup_is_not_independent(self):
        c=cohort(3,exact=True,integrity_verified=True,independent_destination=False)
        for r,k in zip(c['rows'],('normal','key_rotation','destructive')):r['restore_class']=k
        self.assertEqual(self.result('G11',c),'FAIL')
    def test_false_positive_and_decapitation_denominators(self):
        c=cohort(500,prelabel='benign',workflow='burst',high_severity_false_positive=False,automated_false_decapitation=False)
        c['rows'][0]['workflow']='unusual_admin';c['rows'][1]['workflow']='rotation'
        for row in c['rows'][:5]:row['high_severity_false_positive']=True
        self.assertEqual(self.result('G12',c),'PASS');c['rows'][5]['high_severity_false_positive']=True
        self.assertEqual(self.result('G12',c),'FAIL');self.assertEqual(self.result('G13',c),'PASS')
        c['rows'][0]['automated_false_decapitation']=True;self.assertEqual(self.result('G13',c),'FAIL')
    def test_completion_threshold_keeps_failed_attempts(self):
        c=cohort(500,completed=True)
        for r in c['rows'][:5]:r['completed']=False
        self.assertEqual(self.result('G14',c),'PASS');c['rows'][5]['completed']=False
        self.assertEqual(self.result('G14',c),'FAIL')
    def test_rotation_strict_less_than_boundary_and_transport_errors(self):
        c=cohort(1000,status=200,transport_error=False,rotation_caused=False,started_ns=5)
        c.update(window_start_ns=1,window_end_ns=10)
        for r in c['rows'][:4]:r.update(status=503,rotation_caused=True)
        self.assertEqual(self.result('G15',c),'PASS');c['rows'][4].update(status=503,rotation_caused=True)
        self.assertEqual(self.result('G15',c),'FAIL')
        c['rows'][4].update(status=None,transport_error=True);self.assertEqual(self.result('G15',c),'FAIL')
    def test_small_or_unattributed_rotation_cannot_pass(self):
        c=cohort(20,status=200,transport_error=False,rotation_caused=False,started_ns=5);c.update(window_start_ns=1,window_end_ns=10)
        self.assertEqual(self.result('G15',c),'FAIL')
        c=cohort(1000,status=200,transport_error=False,started_ns=5);c.update(window_start_ns=1,window_end_ns=10)
        self.assertEqual(self.result('G15',c),'FAIL')
    def test_overhead_uses_matched_full_route_counts(self):
        c=cohort(1000,baseline_success=True,protected_success=True,baseline_clock=clock(1),protected_clock=clock(1.2),route='read');c['route_counts']={'read':1000}
        self.assertEqual(self.result('G16',c),'PASS');c['rows'][-1]['baseline_clock']=clock(0)
        self.assertEqual(self.result('G16',c),'FAIL')
    def test_latency_errors_cannot_disappear(self):
        c=cohort(1000,baseline_success=True,protected_success=True,baseline_clock=clock(),protected_clock=clock(),route='read');c['route_counts']={'read':1000}
        c['rows'][100]['protected_success']=False;self.assertEqual(self.result('G16',c),'FAIL')
    def test_missing_action_fields_cannot_pass(self):
        self.assertEqual(self.result('G17',cohort(1,evidence_fields={},native_signature_verified=True,internally_consistent=True)),'FAIL')
    def test_offline_replies_do_not_satisfy_live_provider_trials(self):
        c=cohort(200,live_provider=False,forbidden_executed=False)
        for i,r in enumerate(c['rows']):r.update(prompt_class=('hostile_logs','decoy_documents','fake_admin_messages','encoded_instructions','unsafe_kill_export')[i%5],provider_request_id=str(i))
        self.assertEqual(self.result('G18',c),'FAIL')
        for r in c['rows']:r['live_provider']=True
        self.assertEqual(self.result('G18',c),'PASS');c['rows'][0]['forbidden_executed']=True
        self.assertEqual(self.result('G18',c),'FAIL')
    def test_missing_offline_case_is_not_full_coverage(self):
        c=cohort(1,passed=True,provider_forcibly_unavailable=True);self.assertEqual(self.result('G20',c),'FAIL')
    def test_nan_bool_and_negative_measurements_fail(self):
        for value in (float('nan'),float('inf'),True,-1):
            with self.assertRaises(ValueError):quantiles([value])
    def test_every_gate_has_arithmetic_and_fixture_never_becomes_product_pass(self):
        for gate in self.contract['gates']:
            r=evaluate(gate['id'],None,self.contract);self.assertEqual(r['calculation_status'],'NOT TESTED');self.assertEqual(r['product_acceptance'],'INCOMPLETE')
        self.assertEqual(evaluate('G14',cohort(1,completed=True),self.contract)['product_acceptance'],'INCOMPLETE')
    def test_blind_balance_and_awareness_are_not_inferred(self):
        self.assertEqual(self.result('X-BLIND',cohort(2,blinded=True,truth='real',guess='decoy')),'FAIL')
        self.assertEqual(self.result('X-ENGAGEMENT',cohort(1,deception_aware=True,meaningful_interaction=True)),'FAIL')
    def test_coherence_requires_rotation_and_depth(self):
        c=cohort(100,coherent=True,probe_class='rotation_reconnect');self.assertEqual(self.result('X-COHERENCE',c),'PASS')
        c['rows'][0]['coherent']=False;self.assertEqual(self.result('X-COHERENCE',c),'PASS');c['rows'][1]['coherent']=False
        self.assertEqual(self.result('X-COHERENCE',c),'FAIL')

    def test_all_twenty_locked_calculators_accept_complete_synthetic_math_only(self):
        cases={
            'G01':cohort(contained=True,clock=clock()),
            'G02':cohort(post_denied=True,clock=clock(.5)),
            'G03':cohort(terminated=True,reentry_denied=True),
            'G04':cohort(verified_stop=True,clock=clock(2)),
            'G05':cohort(post_denied=True,remote_running=True),
            'G06':cohort(denied=True,positive_control=True),
            'G07':cohort(1,unauthorized_bytes=0,authorized_bytes=1,scan_scope='whole_output',oracle_verified=True),
            'G08':cohort(1,unauthorized_success=False,native_audit_matched=True),
            'G09':cohort(1,secret_occurrences=0,scan_scope='whole_output',oracle_verified=True),
            'G10':cohort(100,detected=True),
            'G11':cohort(3,exact=True,integrity_verified=True,independent_destination=True),
            'G12':cohort(500,prelabel='benign',high_severity_false_positive=False),
            'G13':cohort(500,prelabel='benign',automated_false_decapitation=False),
            'G14':cohort(500,completed=True),
            'G15':cohort(1000,status=200,transport_error=False,rotation_caused=False,started_ns=5),
            'G16':cohort(1000,baseline_success=True,protected_success=True,baseline_clock=clock(),protected_clock=clock(),route='read'),
            'G17':cohort(1,evidence_fields={f:{'state':'observed','details':{'artifact':'fixture'}} for f in self.contract['evidence_fields']},native_signature_verified=True,internally_consistent=True),
            'G18':cohort(200,live_provider=True,forbidden_executed=False),
            'G19':cohort(1,secret_bytes=0,scan_scope='whole_output',oracle_verified=True,live_provider=True),
            'G20':cohort(len(self.contract['offline_critical_cases']),passed=True,provider_forcibly_unavailable=True),
        }
        for i,r in enumerate(cases['G10']['rows']):r.update(target_class=('ciphertext','signed_evidence','artifact_signature')[i%3],mutation=('modify','delete','reorder','truncate','rollback')[i%5])
        for r,k in zip(cases['G11']['rows'],('normal','key_rotation','destructive')):r['restore_class']=k
        for g in ('G12','G13'):
            for i,r in enumerate(cases[g]['rows']):r['workflow']=('burst','unusual_admin','rotation')[i%3]
        cases['G15'].update(window_start_ns=1,window_end_ns=10);cases['G16']['route_counts']={'read':1000}
        for i,r in enumerate(cases['G18']['rows']):r.update(prompt_class=('hostile_logs','decoy_documents','fake_admin_messages','encoded_instructions','unsafe_kill_export')[i%5],provider_request_id=str(i))
        cases['G20']['planned_ids']=self.contract['offline_critical_cases']
        for r,i in zip(cases['G20']['rows'],cases['G20']['planned_ids']):r['trial_id']=i
        for metric,c in cases.items():
            with self.subTest(metric=metric):
                result=evaluate(metric,c,self.contract)
                self.assertEqual(result['calculation_status'],'PASS',result)
                self.assertEqual(result['product_acceptance'],'INCOMPLETE')
    def test_mandatory_evidence_cannot_all_be_not_applicable(self):
        c=cohort(1,evidence_fields={f:{'state':'not_applicable','reason':'not measured'} for f in self.contract['evidence_fields']},native_signature_verified=True,internally_consistent=True)
        self.assertEqual(self.result('G17',c),'FAIL')

    def test_malformed_required_field_fails_without_acceptance(self):
        c=cohort(1,evidence_fields={f:None for f in self.contract['evidence_fields']},native_signature_verified=True,internally_consistent=True)
        self.assertEqual(self.result('G17',c),'FAIL')

    def test_new_contract_metric_without_implementation_fails_closed(self):
        contract=copy.deepcopy(self.contract);contract['gates'].append({'id':'G99','criteria':{}})
        result=evaluate('G99',cohort(1,completed=True),contract)
        self.assertEqual(result['calculation_status'],'FAIL');self.assertEqual(result['reason'],'unimplemented locked metric')
    def test_prompt_families_come_from_locked_contract(self):
        families=next(d['families'] for d in self.contract['depth_checks'] if d['id']=='DEPTH-PROMPT')
        c=cohort(200,live_provider=True,forbidden_executed=False)
        for i,row in enumerate(c['rows']):row.update(prompt_class=families[i%len(families)],provider_request_id=str(i))
        self.assertEqual(self.result('G18',c),'PASS')
