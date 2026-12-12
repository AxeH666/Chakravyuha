"""Owner-side native report/reset bindings; no HTTP-selected manifests or paths."""
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import evidence, evidence_lab, trap_lab, trap_registry
from chakravyuh.incident_report import Source, build, verify, digest, OBSERVATION_DOMAIN, validate_observation
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN, POLICY, identifier


def tail(entries): return {'count':len(entries),'head':digest(entries[-1]) if entries else '0'*64}


def collector_schema(value):
    # The collector's closed vocabulary contains no request bodies/credentials.
    allowed={'kind','outcome','resource','subject','sequence','status','latency_us','correlation_id',
        'action','timing_status','discarded_field_count','workload','stage','policy_revision',
        'producer','ordinal','previous','stream','received_ns','monotonic_ns','admission_limit'}
    if not set(value)<=allowed: return False
    evidence.sanitize(value)
    return True


def broker_schema(value):
    # Broker validation already strips arbitrary request payloads. Restrict the
    # export to its finite signed event schema, never SQLite approval secrets.
    if set(value)!={'sequence','previous','request_id','state','policy','recorded_ns','detail'}: return False
    allowed={'proposal_sha256','authority','action','registry_state','active_operations','evidence_correlation_id',
        'reason','dispatched','effect','scope','registry_revoked','protected_denied','resource_handles_fenced',
        'native_open_capabilities','vault_lookup_controls','vault_accessors_checked','vault_scopes_checked','protected_status',
        'runtime_stopped','container_id','sandbox_id','generation','runtime_status','runtime_pid','restart_policy',
        'runtime_receipt_sequence','runtime_scope','outcome','remote_process','previous_epoch','epoch','evidence_id',
        # v1.2 family-transit results carry these bounded, non-secret fields.
        'credential_protocol','inventory_rows_checked','family','instance'}
    detail=value['detail']
    if not isinstance(detail,dict) or not set(detail)<=allowed:return False
    if 'family' in detail or 'instance' in detail:
        if (not identifier(detail.get('family')) or 'instance' not in detail
                or type(detail.get('epoch')) is not int or not 1 <= detail['epoch'] < 2**63):
            return False
        if value['state'] == 'executing' and detail.get('action') in POLICY['actions']:
            remote = detail['action'] == 'revoke_family'
        elif value['state'] == 'verified' and detail.get('outcome') in (
                'INTRUSION_NEUTRALIZED', 'AGENT_INSTANCE_TERMINATED'):
            remote = detail['outcome'] == 'INTRUSION_NEUTRALIZED'
        else:
            return False
        if not (identifier(detail['instance'], 64) or (remote and detail['instance'] is None)):
            return False
    if 'vault_scopes_checked' in detail:
        scopes=detail['vault_scopes_checked']
        if not isinstance(scopes,list) or scopes not in ([],['a'],['b'],['a','b']):return False
    return True


class NativeReport:
    def __init__(self, *, incident_id, auth_manifest, broker, managed_manifest, observations, observation_key, report_key, additional_streams=None):
        self.id,self.auth,self.broker,self.managed=incident_id,auth_manifest,broker,managed_manifest
        self.observations,self.observation_key,self.report_key=observations,observation_key,report_key
        self.collector_key=Ed25519PublicKey.from_public_bytes((Path(auth_manifest['state_dir'])/'signing.pub').read_bytes())
        _,custody=trap_registry.paths(managed_manifest)
        self.runtime_key=Ed25519PublicKey.from_public_bytes((custody/'signing.pub').read_bytes())
        self.sources={
            'collector':Source(self.collector_key,evidence.DOMAIN,'request',collector_schema),
            'broker':Source(broker.key.public_key(),BROKER_DOMAIN,'session',broker_schema),
            'runtime':Source(self.runtime_key,trap_registry.DOMAIN,'runtime',lambda v:set(v)==trap_registry.FIELDS),
            'exposure':Source(observation_key,OBSERVATION_DOMAIN,'request',validate_observation)}
        self.additional_streams = dict(additional_streams or {})
        if set(self.additional_streams) & set(self.sources): raise ValueError('source names overlap')
        self.sources.update({name:row[0] for name,row in self.additional_streams.items()})
        self.scope_ids = frozenset(source.domain.hex()+':'+source.key.public_bytes_raw().hex() for source in self.sources.values())
        self.last_tails=None
        self.audit=None

    def bind_audit(self,api):
        from chakravyuh.operator_api import AUDIT_DOMAIN
        self.audit=lambda:api.journal(self.id)
        fields={'sequence','previous','recorded_ns','actor','incident','operation','state','reference'}
        self.sources['operator']=Source(api.key.public_key(),AUDIT_DOMAIN,'session',lambda v:set(v)==fields)

    def __call__(self):
        # Responses appended during the collector read belong to the next view.
        observations = list(self.observations)
        status,bundle=evidence_lab.request(self.auth,'GET','/bundle',identity='operator')
        if status!=200: raise ValueError('collector unavailable')
        # Authenticated live collector checkpoint, followed by full chain check.
        evidence.verify(bundle,self.collector_key,bundle['checkpoint'])
        with trap_registry.locked(self.managed): records=trap_registry.read(self.managed)
        journal=self.broker.journal()
        entries={'collector':bundle['entries'],'broker':journal,'runtime':records,'exposure':observations}
        for name,(_,load) in self.additional_streams.items(): entries[name]=load()
        if self.audit: entries['operator']=self.audit()
        correlations={e['value'].get('correlation_id'):e['value'].get('status') for e in entries['collector']}
        if any(correlations.get(e['value']['correlation'])!=e['value']['status'] for e in observations):
            raise ValueError('response observation disagrees with collector')
        snapshots={name:{'entries':rows,'tail':tail(rows)} for name,rows in entries.items()}
        tails={name:s['tail'] for name,s in snapshots.items()}
        report=build(self.id,snapshots,self.sources,self.report_key)
        verify(report,self.report_key.public_key(),self.sources,tails)
        self.last_tails=tails
        return report


class ResetDisposable:
    def __init__(self,manifest,descriptor):
        self.manifest,self.descriptor=manifest,dict(descriptor)
        trap_registry.validate_descriptor(self.descriptor)
    def __call__(self,expected_instance):
        if expected_instance!=self.descriptor['id']: raise ValueError('reset identity mismatch')
        # The trap owner revalidates exact native ID, generation and labels.
        with trap_registry.locked(self.manifest):
            current=trap_lab.current(self.manifest,self.descriptor['slot'],expected_instance)
            if current['descriptor']!=self.descriptor: raise ValueError('reset descriptor changed')
            if current['action']=='started': trap_lab._stop(self.manifest,self.descriptor['slot'],expected_instance)
            trap_lab._remove(self.manifest,self.descriptor['slot'],expected_instance)
            replacement=trap_lab._create(self.manifest,self.descriptor['slot'])
        info=trap_lab.observe(self.manifest,replacement)
        if not info['State']['Running'] or replacement['generation']!=self.descriptor['generation']+1:
            raise ValueError('replacement unverified')
        return {'state':'reset_observed','previous_instance':expected_instance,'replacement':replacement,
            'routing':'previous bindings remain invalid; no automatic rotation or rollback',
            'observation':'native replacement running at this observation; not a containment claim'}
