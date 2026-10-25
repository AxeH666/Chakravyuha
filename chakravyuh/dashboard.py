"""Evidence-backed dashboard projections. No frontend security authority."""
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import trap_registry, world_lab
from chakravyuh.drona import Drona, Source as AnalysisSource
from chakravyuh.evidence import canonical
from chakravyuh.incident_report import Source, digest
from chakravyuh.treasury import EVENT_DOMAIN
from chakravyuh.router_lab import DOMAIN as DECISION_DOMAIN
from runtime import world_server

LAYERS = ((7,'Silent Watchman'),(6,'Rotating Gates'),(5,'Hall of Mirrors'),
          (4,'Trap Chamber'),(3,'Pressure Shield'),(2,'Escape Barrier'),(1,'Poisoned Treasury'))


def dashboard_streams(service):
    """Only producer-owned redacted schemas; no arbitrary evidence uploads."""
    def decisions(value):
        return (set(value)=={'sequence','previous','decision'} and set(value['decision']) <=
            {'correlation','branch','method','workspace_path_sha256','route_version','world_version','at','family','status'})
    def treasury(value):
        return (set(value)=={'sequence','previous','decision'} and set(value['decision']) <=
            {'kind','correlation','family','principal','token_id','epoch','recorded_ns','world_version','route_version',
             'view_sha256','resource','authorization_correlation','operation_id','in_scope_projection_bytes',
             'out_of_scope_bytes','classification','path_sha256','outcome','status'})
    def load_log(log):
        with log.lock: return json.loads(log.path.read_text())
    streams={
        'routing':(Source(service.decision_log.key.public_key(),DECISION_DOMAIN,'rotation',decisions),lambda:load_log(service.decision_log)),
        'treasury':(Source(service.treasury.events.key.public_key(),EVENT_DOMAIN,'request',treasury),lambda:load_log(service.treasury.events))}
    fields={'sequence','previous','instance','world_version','correlation','method','path_sha256','status','response_sha256','elapsed_ms','classification'}
    for label,(manifest,_) in service.worlds.items():
        key=Ed25519PublicKey.from_public_bytes((world_lab.state(manifest)/'world-observer.pub').read_bytes())
        def load(manifest=manifest):
            with trap_registry.locked(manifest):
                world_lab.verify_events(manifest)
                return json.loads((world_lab.state(manifest)/'world-events.json').read_text())
        streams['world_'+label]=(Source(key,world_lab.DOMAIN,'rotation',lambda v:(set(v)==fields or (set(v)==fields|{'actor','family_alias'} and v['actor'] in {'owner_probe','owner_health','owner_preview','routed_session','treasury_session'} and ((v['actor'] in {'routed_session','treasury_session'} and isinstance(v['family_alias'],str) and len(v['family_alias'])==12) or (v['actor'].startswith('owner_') and v['family_alias'] is None)))) and v['classification']=='synthetic'),load)
    return streams


class DashboardView:
    def __init__(self,report,*,routing_service=None,families=(),analysis_transport=None):
        self.report,self.routing,self.families=report,routing_service,tuple(families)
        # A fixture transport is explicitly labelled; production default is offline.
        # This interface cannot select credentials, providers or a live budget.
        self.analysis_transport=analysis_transport

    def __call__(self):
        snapshot=self.report();value=snapshot['value'];artifacts=value['artifacts']
        counts={name:len(row['entries']) for name,row in artifacts.items()}
        evidence_ids={name:[digest(e) for e in row['entries'][-8:]] for name,row in artifacts.items()}
        layer_sources={7:['collector'],6:['broker','routing'],5:[n for n in artifacts if n.startswith('world_')],
                       4:['runtime'],3:['pressure'],2:['network'],1:['treasury']}
        layers=[]
        for number,name in LAYERS:
            sources=[s for s in layer_sources[number] if counts.get(s)]
            layers.append({'number':number,'name':name,'state':'observed' if sources else 'unknown',
                'records':sum(counts[s] for s in sources),'sources':sources,
                'evidence_ids':[i for s in sources for i in evidence_ids[s]],
                'scope':'Historical signed observations; not a current protection guarantee' if sources else 'Not sampled in this incident'})
        timeline=[]
        for name,row in artifacts.items():
            for envelope in row['entries'][-20:]:
                v=envelope['value'];event=v.get('decision',v)
                timeline.append({'source':name,'evidence_id':digest(envelope),'sequence':v.get('ordinal',v.get('sequence')),
                    'kind':event.get('kind',event.get('action',event.get('state','observation'))),
                    'status':event.get('status'),'outcome':event.get('outcome',event.get('state','observed')),
                    'correlation':event.get('correlation_id',event.get('correlation',event.get('request_id'))),
                    'recorded_ns':event.get('recorded_ns',v.get('received_ns'))})
        analysis_sources={};batch=[]
        for layer in layers:
            for name in layer['sources']:
                if name in analysis_sources: continue
                source=self.report.sources[name]
                analysis_sources[name]=AnalysisSource(source.key,source.domain,layer['number'])
                batch.append({'source':name,'envelope':artifacts[name]['entries'][-1]})
        analysis=Drona(analysis_sources,transport=self.analysis_transport,
            provider='offline-schema-fixture' if self.analysis_transport else 'offline',
            model='no-model-call').analyze(batch[:16]) if batch else {'status':'unavailable','narrative':'No verified evidence available.',
                'uncertainty':'No recommendation accepted.','recommendations':[],'provider_response_received':False}
        routes=[];previews=[]
        if self.routing:
            for family in self.families:
                try:
                    with self.routing.rotation_lock:
                        route=self.routing.router.current(family,verify_chain=True)
                        if not route: continue
                        state={k:route.get(k) for k in ('world_version','credential_version','route_version','decoy_seed','sandbox_instance_id','state','expires_at','sandbox_label')}
                        state.update(family_alias=digest(family)[:12],observed_at_ns=time.time_ns(),integrity='owner router chain verified')
                        state['health']=self.routing.world_health_of(route)
                        if route.get('expires_at',0)<=time.time(): state['state']='expired'
                        with self.routing.registry.connect() as connection:
                            row=connection.execute('SELECT state FROM sessions.families WHERE id=%s',(family,)).fetchone()
                        state['session_state']=row['state'] if row else 'unknown'
                        routes.append(state)
                except Exception:
                    routes.append({'family_alias':digest(family)[:12],'state':'unknown','health':'unknown','integrity':'unavailable'})
            # Read only the fixed synthetic file from an owner-registered world;
            # compare with owner provenance before exposing any decoy content.
            for label,(manifest,descriptor) in self.routing.worlds.items():
                try:
                    spec=world_lab.require(manifest);path='/worlds/'+spec['world_version']+'/files/0'
                    status,reply=world_lab.request(manifest,descriptor,'GET',path,actor='owner_preview')
                    expected=world_server.generate(spec)[path]
                    if status!=200 or reply.get('data')!=expected['data']: raise ValueError('synthetic response mismatch')
                    content=dict(reply['data']['content']);content.pop('api_key',None)
                    previews.append({'world':label,'world_version':spec['world_version'],'classification':'synthetic',
                        'content':content,'credential':'Inactive synthetic credential omitted from display',
                        'observation':'Native response matched owner-generated synthetic provenance'})
                except Exception: previews.append({'world':label,'classification':'unknown','observation':'Synthetic source unavailable'})
        return {'incident_id':self.report.id,'observed_at_ns':time.time_ns(),'report_digest':digest(snapshot),
            'observation':'historical evidence plus separately timestamped routing observations',
            'product_acceptance':'INCOMPLETE','layers':layers,'timeline':timeline,'worlds':routes,'decoys':previews,
            'analysis':analysis,'external_provider_acceptance':'NOT TESTED','coverage':value['coverage'],
            'exposure':dict(value['exposure'],scope='Parsed record-field construction observations; not whole-response or wire disclosure proof'),
            'scenario_runner':{'state':'unavailable','reason':'No owner-configured scenario runner is attached to this incident'},
            'vault':{'status':value['coverage']['vault'],'boundary':'Independent Vault authorization; DRONA has no master-key access',
                'note':'A broker handle-fence record is not a complete Vault or backup acceptance result'},
            'evidence_counts':counts}
