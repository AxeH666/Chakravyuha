"""Frozen 50-request revoked-client cohort. No authority or permission mutation."""
import re

from chakravyuh.adapters import android_file_policy as p
from chakravyuh.adapters.workload import check
from chakravyuh.evidence import digest
from chakravyuh.response_broker import BrokerDenied,identifier

MANIFEST = b'CHAKRAVYUH-ANDROID-FILE-COHORT-MANIFEST-v1\0'
SEAL = b'CHAKRAVYUH-ANDROID-FILE-COHORT-SEAL-v1\0'
FIELDS = {'schema','cohort_id','report_registration','scope_id','cycle','count','source_revision','apk_sha256',
          'revocation_request','ticket_sha256','receipt_sha256','expected_revision','starts_ns','expires_ns',
          'observation_deadline_ns','interval_ns'}
COUNT=50
DEADLINE_NS=5_000_000_000
INTERVAL_NS=3_000_000_000
NOTE='Complete matched source cohort only; lifecycle, recovery, latency, second cycle and native management remain separate.'
PROOF_FIELDS={'schema','cohort_id','manifest_sha256','scope_id','cycle','source_revision','apk_sha256',
              'revocation_request','policy_revision','source_mode','denials','exact_sibling_reads','individually_matched',
              'baseline_sha256','matches_sha256','recorded_ns','revocation_latency_ns','physical_protocol','note'}


def bounded(value):return type(value) is int and 0<=value<2**63


def manifest_value(envelope,verifier):
    value=check(envelope,verifier.owner,MANIFEST,FIELDS)
    if (value['schema']!='android-file-cohort-v1' or not identifier(value['cohort_id'])
            or value['report_registration']!=digest(verifier.envelope) or value['scope_id']!=digest(verifier.scope)
            or type(value['cycle']) is not int or value['cycle'] not in (1,2)
            or type(value['count']) is not int or value['count']!=COUNT
            or not isinstance(value['source_revision'],str) or not re.fullmatch('[a-f0-9]{40}',value['source_revision'])
            or not identifier(value['apk_sha256'],64)
            or any(not identifier(value[k],64) for k in ('revocation_request','ticket_sha256','receipt_sha256'))
            or not bounded(value['expected_revision'])
            or any(not bounded(value[k]) for k in ('starts_ns','expires_ns','observation_deadline_ns','interval_ns'))
            or not value['starts_ns']<value['expires_ns']<=value['starts_ns']+900_000_000_000
            or value['observation_deadline_ns']!=DEADLINE_NS or value['interval_ns']!=INTERVAL_NS):
        raise BrokerDenied('finite frozen cohort manifest required')
    return value


def manifest(envelope,ticket,receipt,verifier):
    verifier.payload('ticket',ticket)
    verifier.payload('receipt',receipt)
    value=manifest_value(envelope,verifier)
    written=check(receipt,verifier.keys['writer'],p.RECEIPT,p.RECEIPT_FIELDS)
    dispatch,grant=p.verify_ticket(ticket,verifier.keys,verifier.scope,written['completed_ns'])
    expected=dict(scope_id=digest(verifier.scope),revision=grant['expected_revision']+1,allowed=False,
        phase='revoked',last_request=dispatch['request_id'],issuer_epoch=grant['issuer_epoch'],access_until_ns=0)
    if (grant['action']!=p.REVOKE
            or written['request_id']!=dispatch['request_id'] or written['ticket_id']!=digest(ticket)
            or written['scope_id']!=digest(verifier.scope) or written['state']!=expected
            or written['before_revision']!=grant['expected_revision']
            or value['revocation_request']!=dispatch['request_id'] or value['ticket_sha256']!=digest(ticket)
            or value['receipt_sha256']!=digest(receipt)
            or value['expected_revision']!=expected['revision']
            or written['completed_ns']>value['starts_ns']):
        raise BrokerDenied('frozen revoked-file cohort scope differs')
    return value


def verify_cohort(envelope,ticket,receipt,baseline,snapshots,client_rows,verifier):
    """All 50 observations required. No filtering, inferred denials or cross-clock latency."""
    plan=manifest(envelope,ticket,receipt,verifier)
    before=verifier._native(baseline)
    if (not isinstance(snapshots,list) or len(snapshots)!=COUNT or not isinstance(client_rows,list) or len(client_rows)!=COUNT
            or any(not isinstance(row,dict) for row in client_rows)
            or [row.get('slot') for row in client_rows]!=list(range(1,COUNT+1))
            or len({row.get('path') for row in client_rows})!=COUNT):
        raise BrokerDenied('complete ordered 50-request cohort required')
    if before['phone']['grant_revision']!=plan['expected_revision'] or before['phone']['authority_connected'] is not True:
        raise BrokerDenied('revoked policy and healthy sibling baseline required')
    epoch=receipt['value']['state']['issuer_epoch'];origin=before['phone'];previous=before['recorded_ns']
    if (origin['issuer_epoch']!=epoch or previous<plan['starts_ns'] or previous>=plan['expires_ns']
            or not {'laptop_denials','other_denials'}<=origin.keys()):
        raise BrokerDenied('cohort baseline epoch or window differs')
    matches=[]
    for index,(snapshot,row) in enumerate(zip(snapshots,client_rows),1):
        native=verifier._native(snapshot);verifier._iphone(row);phone=native['phone']
        if (row.get('passed') is not True or row.get('expected')!='denied' or row.get('status')!=403
                or row.get('response_bytes')!=0 or row.get('sha256') is not None
                or not bounded(row.get('elapsed_ns')) or row['elapsed_ns']>DEADLINE_NS
                or phone['session']!=origin['session'] or phone['issuer_epoch']!=epoch
                or phone['authority_connected'] is not True or phone['grant_revision']!=plan['expected_revision']
                or phone['last_denied_client']!='iphone' or phone['last_denied_path']!=row['path']
                or phone['iphone_denials']!=origin['iphone_denials']+index
                or phone['denials']!=origin['denials']+index or phone['iphone_reads']!=origin['iphone_reads']
                or phone['reads']!=origin['reads']+index
                or phone['anonymous_denials']!=origin['anonymous_denials']
                or phone['laptop_reads']!=origin['laptop_reads']+index
                or any(phone.get(k)!=origin.get(k) for k in ('laptop_denials','other_denials'))
                or not previous<native['recorded_ns']<=plan['expires_ns']):
            raise BrokerDenied('individual native/client/control correlation failed')
        previous=native['recorded_ns']
        matches.append(digest(dict(native=snapshot,client=row)))
    return dict(schema='android-file-cohort-proof-v1',cohort_id=plan['cohort_id'],manifest_sha256=digest(envelope),
        scope_id=plan['scope_id'],cycle=plan['cycle'],source_revision=plan['source_revision'],apk_sha256=plan['apk_sha256'],
        revocation_request=plan['revocation_request'],policy_revision=plan['expected_revision'],
        source_mode=verifier.value['mode'],denials=COUNT,exact_sibling_reads=COUNT,individually_matched=COUNT,
        baseline_sha256=digest(baseline),matches_sha256=digest(matches),
        recorded_ns=previous,revocation_latency_ns=None,physical_protocol='INCOMPLETE',
        note=NOTE)


def seal_value(envelope,verifier):
    value=check(envelope,verifier.keys['verifier'],SEAL,PROOF_FIELDS)
    if (value['schema']!='android-file-cohort-proof-v1' or value['source_mode']!=verifier.value['mode']
            or value['scope_id']!=digest(verifier.scope) or not identifier(value['cohort_id'])
            or type(value['cycle']) is not int or value['cycle'] not in (1,2)
            or not isinstance(value['source_revision'],str) or not re.fullmatch('[a-f0-9]{40}',value['source_revision'])
            or any(not identifier(value[k],64) for k in ('manifest_sha256','apk_sha256','revocation_request','baseline_sha256','matches_sha256'))
            or any(type(value[k]) is not int or value[k]!=COUNT for k in ('denials','exact_sibling_reads','individually_matched'))
            or not bounded(value['policy_revision']) or not bounded(value['recorded_ns'])
            or value['revocation_latency_ns'] is not None or value['physical_protocol']!='INCOMPLETE' or value['note']!=NOTE):
        raise BrokerDenied('finite matched cohort seal required')
    return value


def verify_sealed_bundle(bundle,verifier):
    fields={'manifest','ticket','receipt','baseline','snapshots','client_rows','seal'}
    if not isinstance(bundle,dict) or set(bundle)!=fields:
        raise BrokerDenied('complete original cohort sources required')
    expected=verify_cohort(*(bundle[k] for k in ('manifest','ticket','receipt','baseline','snapshots','client_rows')),verifier)
    actual=seal_value(bundle['seal'],verifier)
    if actual!=expected:raise BrokerDenied('cohort seal differs from source records')
    return actual


def verify_two_cycles(first_bundle,second_bundle,first_verifier,second_verifier):
    """Reverify original sources. Totals alone never establish qualified counts."""
    first=verify_sealed_bundle(first_bundle,first_verifier)
    second=verify_sealed_bundle(second_bundle,second_verifier)
    a,b=first_verifier.scope,second_verifier.scope
    if ((first['cycle'],second['cycle'])!=(1,2) or first['source_revision']!=second['source_revision']
            or first['apk_sha256']!=second['apk_sha256']
            or a['registration_sha256']==b['registration_sha256'] or a['file_sha256']==b['file_sha256']):
        raise BrokerDenied('two fresh frozen-source file cohorts required')
    return dict(denials=100,exact_sibling_reads=100,individually_matched=100,physical_protocol='INCOMPLETE',
        source_modes=[first['source_mode'],second['source_mode']],
        scope='Matched original-source counts only; timing, recovery, lifecycle, authority and management remain separate.')
