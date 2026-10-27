"""LP-06/07 offered-load worker, derived from frozen comparison worker_v1.
Never imports or invokes a model transport. Does not alter the old harness.
"""
import argparse, random, concurrent.futures, fcntl, hashlib, http.client, json, os, platform, socket, subprocess, sys, threading, time, traceback, uuid
from pathlib import Path
ROOT=Path.cwd();sys.path.insert(0,str(ROOT));os.umask(0o077)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from chakravyuh import runtime, business_lab, resource_lab, backup_lab, session_lab
from chakravyuh.authorization import tls_context, PATHS
from chakravyuh.resource_probe import inputs
from chakravyuh.evidence import canonical
from chakravyuh.vault import Client
import psycopg
import offered_v1

P=argparse.ArgumentParser()
P.add_argument('--revision',required=True)
P.add_argument('--cpu',type=float,choices=[.5,1,2],required=True)
P.add_argument('--block',type=int,choices=[0,1,2],default=0)
P.add_argument('--rates',type=int,nargs='+',choices=[10,25,50],default=[25])
P.add_argument('--seconds',type=int,choices=[2,60],default=60)
P.add_argument('--profiles',nargs='+',choices=['contended','independent'],default=['contended','independent'])
args=P.parse_args()
assert len(set(args.rates))==len(args.rates) and len(set(args.profiles))==len(args.profiles)
# Fixed inherited observation settings; old HTTP/1.0 trace wrapper is never run.
args.mode='ordinary';args.topology='pressure';args.internal=False;args.cold_cycles=0
args.seed=20261027;args.concurrency=[];args.count=0
SHARED=Path(runtime.run('git','rev-parse','--path-format=absolute','--git-common-dir')).parent/'.local'
BASE=SHARED/'latency-program-20261026';BASE.mkdir(mode=0o700,exist_ok=True)
RUN=BASE/('capacity-'+uuid.uuid4().hex);RUN.mkdir(mode=0o700)
def save(name,value):
    p=RUN/name;p.write_bytes(value if isinstance(value,bytes) else canonical(value));p.chmod(0o600)
def event(name,**kw):print(json.dumps(dict(run=str(RUN),phase=name,**kw)),flush=True)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
lease=open(SHARED/'native-suite.lock','a+b');fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
marker=SHARED/'native-suite-active.json'
if marker.exists():raise RuntimeError('unreconciled existing native marker')
assert not runtime.run('git','status','--porcelain')
revision=runtime.run('git','rev-parse','HEAD');assert revision==args.revision
key=Ed25519PrivateKey.generate();save('signing.pub',key.public_key().public_bytes_raw())
source=inputs();plan=dict(schema='latency-offered-plan-v1',revision=revision,arguments=vars(args),source_inputs=source,
 harness_sha256=sha(Path(__file__)),helper_sha256=sha(Path(offered_v1.__file__)),
 timings='fresh client TLS included, SSL context construction excluded; arrival_latency includes intended-arrival delay, latency_ms is client service time; no trace attribution',
 planned_measured=2*len(args.profiles)*sum(args.rates)*args.seconds,warmups_per_route_variant=5,
 cold='first route request after service start, no host/disk cache drop; no claim of fully cold filesystem',
 security='frozen source; only trusted authorizer CPU quota varied; all admission/durability rules unchanged',external_provider_calls=0)
save('plan.json',{'value':plan,'signature':key.sign(b'CHAKRA-DEEP-LATENCY-PLAN-v1\0'+canonical(plan)).hex()})
marker.write_bytes(canonical(dict(run_id=RUN.name,pid=os.getpid(),directory=str(RUN),kind='offered-capacity')));marker.chmod(0o600)
report=dict(source_revision=revision,source_inputs=source,plan_sha256=sha(RUN/'plan.json'),phase='startup',rows=[],blocks=[],cleanup_verified=False,
 external_provider_calls=0,product_acceptance='INCOMPLETE',environment=dict(host=platform.uname()._asdict()))
m=None;old_compose=business_lab.compose;old_run=subprocess.run;owned={};owned_image_tags={};planned_build_tags=set();ctx={};credentials={};write_lock=threading.Lock()
sampler_stop=threading.Event();sampler_threads=[]
def captured(*a,**kw):
    r=old_run(*a,**kw)
    if r.returncode:
        with write_lock,(RUN/'failed-commands.private.jsonl').open('a') as f:f.write(json.dumps(dict(args=r.args,code=r.returncode,stdout=r.stdout,stderr=r.stderr),default=str)+'\n')
    return r
subprocess.run=captured

def invoke(w,variant,label,concurrency,index,retain=True):
    subject=w['subject'];target=PATHS[w['path']];expected=(oracle if variant=='protected' else baseline)[target]
    token=credentials[subject]['token'] if variant=='protected' else baseline_tokens[subject]
    body=json.dumps(expected) if w['method']=='PUT' else None
    traceid=uuid.uuid4().hex
    headers={'Authorization':'Bearer '+token,'X-Chakra-Diag-Id':traceid}
    if body:headers['Content-Type']='application/json'
    c=http.client.HTTPSConnection('localhost',m['ports']['edge' if variant=='protected' else 'baseline_edge'],context=ctx[subject if subject.startswith('service-') else 'client'],timeout=4)
    row=dict(trace_id=traceid,variant=variant,workload=w['name'],method=w['method'],label=label,concurrency=concurrency,index=index,
             start_ns=time.monotonic_ns(),wall_start_ns=time.time_ns(),status=None,exact=False,response_complete=False)
    try:
        s=time.monotonic_ns();row['connect_start_ns']=s;c.connect();row['connect_end_ns']=time.monotonic_ns();row['connect_tls_ns']=row['connect_end_ns']-s
        s=time.monotonic_ns();row['send_start_ns']=s;c.request(w['method'],w['path'],body=body,headers=headers);row['send_ns']=time.monotonic_ns()-s
        s=time.monotonic_ns();row['headers_start_ns']=s;r=c.getresponse();row['headers_ns']=time.monotonic_ns()-s;row['status']=r.status
        s=time.monotonic_ns();raw=r.read(16385);row['read_ns']=time.monotonic_ns()-s
        row['response_complete']=len(raw)<=16384 and r.length in (None,0)
        row['response_sha256']=hashlib.sha256(raw).hexdigest();row['response_bytes']=len(raw)
        row['body_end_ns']=time.monotonic_ns()
        v=json.loads(raw);row['exact']=v.get('record')==expected;row['operation']=v.get('operation_id');row['correlation']=v.get('evidence_correlation_id')
    except Exception as e:row['error_type']=type(e).__name__
    finally:
        s=time.monotonic_ns();c.close();row['close_ns']=time.monotonic_ns()-s
        row['end_ns']=time.monotonic_ns();row['latency_ms']=(row.get('body_end_ns',row['end_ns'])-row['start_ns'])/1e6
        if retain:
          with write_lock:
            report['rows'].append(row)
            with (RUN/'requests.jsonl').open('a') as f:f.write(json.dumps(row,separators=(',',':'))+'\n')
    return row

def build_overrides(original, revision, run_id):
    """Per-side image overrides for every buildable service.

    Buildable means the service already has a build section (guard, lab-dns,
    transport: keep THEIR build, override only the tag) or is pinned to the
    owned product image (authorizer/business/fixture/baseline: without a
    per-side build they would silently run whatever checkout last refreshed
    the shared tag, invalidating the comparison — inject the Evidence build).
    """
    overrides={'services':{}}; planned=set()
    for name,service in original['services'].items():
        owned = service.get('image','').startswith('chakravyuh-evidence:')
        if 'build' in service or owned:
            image=service['image'].rsplit(':',1)[0]+':lp-'+revision[:16]+'-'+run_id.removeprefix('capacity-')
            planned.add(image)
            override={'image':image}
            if 'build' not in service:
                override['build']={'context':'..','dockerfile':'runtime/Evidence.Dockerfile'}
            overrides['services'][name]=override
    return overrides, planned


def db_configs():
    s=Path(m['state_dir'])
    return {'control':dict(host=str(s/'pgsocket'),dbname='chakra',user='postgres',password=(s/'admin.password').read_text().strip()),
            'protected':business_lab.db_config(m),'baseline':business_lab.db_config(m,'baseline')}

def snapshot(label):
    out=dict(label=label,wall_ns=time.time_ns(),monotonic_ns=time.monotonic_ns(),containers={},databases={},engine={})
    endpoint=runtime.run('docker','context','inspect','--format','{{.Endpoints.docker.Host}}')
    for name,cid in owned.items():
        runtime.ensure_owned(m,cid)
        out['engine'][name]=offered_v1.engine_counters(endpoint,cid)
    cmd=['sh','-c','for f in /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.events /sys/fs/cgroup/io.stat /sys/fs/cgroup/cpu.pressure /sys/fs/cgroup/io.pressure /sys/fs/cgroup/memory.pressure /proc/1/io; do echo "$f"; cat "$f"; done']
    for name,cid in owned.items():
        try:out['containers'][name]=runtime.run('docker','exec',cid,*cmd,timeout=10)
        except Exception as e:out['containers'][name]={'error_type':type(e).__name__}
    for name,conf in db_configs().items():
        with psycopg.connect(**dict(conf,autocommit=True,connect_timeout=2)) as db:
            out['databases'][name]={}
            for table in ('pg_stat_wal','pg_stat_io','pg_stat_database'):
                out['databases'][name][table]=db.execute('SELECT row_to_json(t) FROM '+table+' t').fetchall()
            out['databases'][name]['settings']=db.execute("SELECT name,setting FROM pg_settings WHERE name IN ('fsync','synchronous_commit','full_page_writes','track_io_timing','track_wal_io_timing','shared_buffers','wal_sync_method')").fetchall()
    try:
        client=Client(m,token=diag_token,timeout=5)
        status,value,_=client.call('GET','sys/metrics');out['vault_metrics']={'status':status,'value':value}
        c=http.client.HTTPSConnection('localhost',m['vault_port'],context=client.context,timeout=5)
        try:
            c.request('GET','/v1/sys/metrics?format=prometheus',headers={'X-Vault-Token':diag_token})
            r=c.getresponse();raw=r.read(8388609)
            if len(raw)>8388608:raise RuntimeError('metrics response exceeded bound')
            save('vault-prometheus-'+label+'.private.txt',raw);out['prometheus_status']=r.status
        finally:c.close()
    except Exception as e:out['vault_metrics_error']=type(e).__name__
    out['host']={p:Path(p).read_text() for p in ('/proc/stat','/proc/meminfo','/proc/pressure/cpu','/proc/pressure/io','/proc/diskstats')}
    save('snapshot-'+label+'.json',out)
    return out


try:
    report['environment']['runtime']=runtime.preflight()
    event('bootstrap');report['phase']='bootstrap'
    if args.topology=='resource':m=resource_lab.bootstrap('chakravyuh-latency-'+uuid.uuid4().hex[:8])
    else:
        from chakravyuh import pressure_lab
        m=pressure_lab.bootstrap('chakravyuh-latency-'+uuid.uuid4().hex[:8])
    s=Path(m['state_dir']);report['fixture']={k:m[k] for k in ('project','instance','state_dir')}
    # pressure_lab.bootstrap delegates to backup_lab.bootstrap, which already
    # performs and preserves this exact native port qualification.
    if args.topology=='resource':backup_lab.choose_desktop_ports(m)
    # Observation-only metrics configuration of this fresh owned fixture.
    with (s/'vault.hcl').open('a') as f:f.write('\ntelemetry {\n prometheus_retention_time = "1h"\n disable_hostname = true\n}\n')
    diag_token=None
    def provision_extra(fixture,root):
        global diag_token
        if args.topology=='pressure':
            from chakravyuh import backup_vault,artifact_vault
            backup_vault.configure(fixture,root);artifact_vault.configure(fixture,root)
        root.require('PUT','sys/config/auditing/request-headers/X-Chakra-Diag-Span',{'hmac':False})
        paths={'sys/metrics':{'capabilities':['read']}}
        if args.internal:paths['sys/pprof/profile']={'capabilities':['read','sudo']}
        root.require('PUT','sys/policies/acl/latency-observer',{'policy':json.dumps({'path':paths})})
        # Bootstrap root is revoked after provisioning; this narrowly scoped
        # observer must survive that revocation without inheriting root authority.
        auth=root.require('POST','auth/token/create-orphan',{'policies':['latency-observer'],'no_default_policy':True,'ttl':'3600s','renewable':False})['auth']
        diag_token=auth['client_token'];(s/'latency-observer-token').write_text(diag_token)
    resource_lab.prepare(m,configure_extra=provision_extra)
    if args.topology=='pressure':
        from chakravyuh import backup_store
        _,custody=backup_store.roots(m['project'])
        backup_store.write(custody/'unseal-shares.json',{'keys_base64':json.loads((s/'operator-custody.json').read_text())['keys_base64']})
    # Counters only. Durability and all role/lock/timeout limits stay unchanged.
    original=json.loads(old_compose(m,'config','--format','json'))
    overrides, planned_tags = build_overrides(original, revision, RUN.name)
    planned_build_tags.update(planned_tags)
    assert original['services']['authorizer']['cpus']==.5
    overrides['services'].setdefault('authorizer',{})['cpus']=args.cpu
    if args.topology=='pressure':
        from chakravyuh import escape_lab
        # The native guard verifier pins the exact image name. Bind it to this
        # fixture's source-specific build tag; retain every confinement/rules
        # assertion and capture the actual immutable image ID below.
        guard_tag=overrides['services']['escape-a']['image']
        assert overrides['services']['escape-b']['image']==guard_tag
        report['guard_image_binding']={'original':escape_lab.GUARD_IMAGE,'expected':guard_tag}
        escape_lab.GUARD_IMAGE=guard_tag
    for name in ('evidence-db','protected-db','baseline-db'):
        overrides['services'].setdefault(name,{}).update({'command':original['services'][name]['command']+['-c','track_io_timing=on','-c','track_wal_io_timing=on']})
    envoy_path=s/'envoy.json';envoy=json.loads(envoy_path.read_text())
    for listener in envoy['static_resources']['listeners']:
        h=listener['filter_chains'][0]['filters'][0]['typed_config']
            log=h['access_log'][0]['typed_config']['log_format']['json_format']
        log.update(trace_id='%REQ(X-CHAKRA-DIAG-ID)%',start='%START_TIME(%s.%9f)%',upstream_ms='%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%',response_flags='%RESPONSE_FLAGS%',request_duration_ms='%REQUEST_DURATION%',response_duration_ms='%RESPONSE_DURATION%')
        log.update(upstream_host='%UPSTREAM_HOST%',upstream_transport_failure='%UPSTREAM_TRANSPORT_FAILURE_REASON%',response_details='%RESPONSE_CODE_DETAILS%')
    envoy_path.write_bytes(canonical(envoy));save('diagnostic-envoy.json',envoy)
    override=s/'latency-override.json';override.write_bytes(canonical(overrides));save('override.json',overrides)
    def compose(fixture,*a):
        if fixture['instance']!=m['instance']:raise RuntimeError('unexpected fixture')
        return old_compose(fixture,'-f',str(override),*a)
    business_lab.compose=compose
    event('startup');report['phase']='startup'
    if args.topology=='resource':resource_lab.start(m)
    else:
        from chakravyuh import pressure_lab,artifact_lab
        artifact_lab.seed(m);pressure_lab.start(m)
    conf=json.loads(compose(m,'config','--format','json'));save('effective-compose.private.json',conf)
    for name in conf['services']:
        cid=compose(m,'ps','-q',name)
        if not cid:continue
        info=runtime.ensure_owned(m,cid);owned[name]=cid
        if name=='authorizer':assert info['HostConfig']['NanoCpus']==int(args.cpu*1e9)
        report.setdefault('owned_images',{})[name]={'id':cid,'image_id':info['Image'],'state':info['State'],'memory':info['HostConfig']['Memory'],'nano_cpus':info['HostConfig']['NanoCpus']}
        if 'build' in conf['services'][name]:owned_image_tags[conf['services'][name]['image']]=info['Image']
    oracle=json.loads((s/'plaintext-oracle.json').read_text());baseline=json.loads((s/'baseline-records.json').read_text())
    baseline_tokens=json.loads((s/'baseline-credentials.json').read_text());boots=json.loads((s/'bootstrap-credentials.json').read_text())
    ctx={n:tls_context(s/'pki',n) for n in ('client','service-a','service-b')}
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    native=runtime.run('docker','exec',owned['authorizer'],'cat','/proc/sys/kernel/random/boot_id').strip()
    save('clock-context.json',dict(host_boot_id=boot,authorizer_boot_id=native,same_boot=boot==native))
    workloads=json.loads((ROOT/'contracts/business-baseline-v1.json').read_text())['workloads']
    random.Random(args.seed+args.block).shuffle(workloads)
    save('route-order.json',[w['name'] for w in workloads])
    def login(subject):
        status,v,_=session_lab.request(m,'POST','/login',body={'bootstrap_token':boots[subject]})
        if status!=201:raise RuntimeError('login failed')
        credentials[subject]=v
    event('measure');report['phase']='measure'
    snapshot('before')
    for profile_index,profile in enumerate(args.profiles):
        offered_workloads=offered_v1.workloads(profile)
        for rate in args.rates:
            variants=('baseline','protected') if (profile_index+args.block)%2==0 else ('protected','baseline')
            for variant in variants:
                for subject in ('service-a','service-b'):login(subject)
                for w in offered_workloads:
                    invoke(w,variant,'first_route',1,-1)
                    for i in range(5):invoke(w,variant,'warmup',1,i)
                label=profile+'-'+str(rate)+'-'+variant
                snapshot(label+'-before')
                rows=[]
                def execute(index):
                    return invoke(offered_workloads[index%4],variant,'measured',8,index,retain=False)
                def emit(row):
                    w=offered_workloads[row['index']%4]
                    row.update(profile=profile,rate=rate,variant=variant,label='measured',
                               workload=w['name'],subject=w['subject'],method=w['method'],path=w['path'])
                    rows.append(row);report['rows'].append(row)
                    with (RUN/'requests.jsonl').open('a') as f:f.write(json.dumps(row,separators=(',',':'))+'\n')
                cohort=offered_v1.schedule(rate,args.seconds,execute,emit)
                cohort.update(profile=profile,rate=rate,variant=variant,
                    executed=sum(r['outcome']=='executed' for r in rows),
                    drops=sum(r['outcome']=='dropped' for r in rows),
                    successful=sum(r['status']==200 and r['exact'] and r['response_complete'] for r in rows))
                assert len(rows)==cohort['planned'] and len({r['index'] for r in rows})==len(rows)
                report['blocks'].append(cohort);event('cohort',**cohort)
                snapshot(label+'-after')
    sampler_stop.set()
    for t in sampler_threads:t.join(25)
    if any(t.is_alive() for t in sampler_threads):raise RuntimeError('sampler failed to finish')
    snapshot('after')
    measured_rows=[r for r in report['rows'] if r['label']=='measured']
    complete=(len(report['rows'])>0 and len(measured_rows)==plan['planned_measured'])
    report['result']=('COLLECTED' if complete and all(r['status']==200 and r['exact'] and r['response_complete'] for r in report['rows']) else 'COLLECTED_WITH_FAILURES') if complete else 'INCOMPLETE'
except BaseException as e:
    report['result']='INCOMPLETE';report['error_type']=type(e).__name__;save('failure.private.txt',traceback.format_exc().encode())
finally:
    sampler_stop.set()
    for t in sampler_threads:t.join(25)
    event('collect_and_cleanup');report['phase_at_finish']=report['phase']
    if m:
        if not owned:
            try:
                for cid in runtime.run('docker','container','ls','-aq','--filter','label=io.chakravyuh.instance='+m['instance']).split():
                    info=runtime.ensure_owned(m,cid);owned[info['Config']['Labels'].get('com.docker.compose.service',cid)]=cid
            except Exception as e:report['discovery_error_type']=type(e).__name__
        for name,cid in owned.items():
            try:
                info=runtime.ensure_owned(m,cid)
                # Startup can fail before the ordinary inventory loop. Retain
                # image ownership then too, so exact cleanup remains possible.
                tag=info['Config']['Image']
                if tag in planned_build_tags:owned_image_tags[tag]=info['Image']
                if info['HostConfig']['LogConfig']['Type']=='none':
                    report.setdefault('logging_disabled',[]).append(name)
                    continue
                raw=runtime.run('docker','logs',cid,include_stderr=True,timeout=15).encode();save(name+'-log.private.txt',raw)
            except Exception as e:report.setdefault('capture_errors',[]).append([name,type(e).__name__])
        s=Path(m['state_dir'])
        for p in (s/'diagnostic-output').glob('*.jsonl') if (s/'diagnostic-output').exists() else []:save('spans-'+p.name,p.read_bytes())
        audit=s/'vault-audit/audit.jsonl'
        if audit.exists():save('vault-audit.private.jsonl',audit.read_bytes())
        try:
            business_lab.stop(m)
            remaining={kind:runtime.run('docker',kind,'ls','-aq' if kind=='container' else '-q','--filter','label=io.chakravyuh.instance='+m['instance']).split() for kind in ('container','network')}
            report['cleanup_verified']=not any(remaining.values());report['remaining']=remaining
            report['owned_build_tags']=owned_image_tags
            report['removed_build_tags']=[]
            if report['cleanup_verified']:
                for tag,image_id in owned_image_tags.items():
                    if runtime.run('docker','image','inspect',tag,'--format','{{.Id}}')!=image_id:
                        raise RuntimeError('owned build tag changed; refusing image cleanup')
                    # Remove the exact recorded image ID, not a tag that could be
                    # retagged between inspection and removal.
                    runtime.run('docker','image','rm',image_id)
                    try:still=runtime.run('docker','image','inspect',tag,'--format','{{.Id}}')
                    except Exception:still=None
                    if still is not None:raise RuntimeError('owned build tag still present')
                    report['removed_build_tags'].append(tag)
        except Exception as e:report['cleanup_error_type']=type(e).__name__
    report['build_tags_cleanup_verified']=set(report.get('removed_build_tags',[]))==planned_build_tags
    report['cleanup_verified']=report['cleanup_verified'] and report['build_tags_cleanup_verified']
    business_lab.compose=old_compose
    report['source_unchanged']=source==inputs() and revision==runtime.run('git','rev-parse','HEAD') and not runtime.run('git','status','--porcelain')
    report['planned_measured']=plan['planned_measured']
    report['accounted_measured']=sum(r['label']=='measured' for r in report['rows'])
    report['executed_measured']=sum(r['label']=='measured' and r.get('outcome')=='executed' for r in report['rows'])
    report['dropped_measured']=sum(r['label']=='measured' and r.get('outcome')=='dropped' for r in report['rows'])
    report['unexecuted_measured']=report['planned_measured']-report['accounted_measured']
    report['finished_ns']=time.time_ns()
    report['artifact_sha256']={p.name:sha(p) for p in RUN.iterdir() if p.is_file() and p.name!='manifest.json'}
    save('manifest.json',{'value':report,'signature':key.sign(b'CHAKRA-DEEP-LATENCY-RUN-v1\0'+canonical(report)).hex()})
    if report['cleanup_verified'] and json.loads(marker.read_text())['run_id']==RUN.name:marker.unlink()
    fcntl.flock(lease,fcntl.LOCK_UN);lease.close()
    event('finished',result=report['result'],requests=len(report['rows']),cleanup=report['cleanup_verified'],source_unchanged=report['source_unchanged'])

raise SystemExit(0 if report.get('result') in ('COLLECTED','COLLECTED_WITH_FAILURES') and report['cleanup_verified'] and report['source_unchanged'] and report['unexecuted_measured']==0 else 1)
