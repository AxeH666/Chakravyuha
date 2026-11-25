"""Owned control deployment and matched pilot measurements. Test tooling only."""

import copy
import hashlib
import json
import socket
import threading
import time
import uuid

from chakravyuh import runtime
from chakravyuh.sampling import Sampler,stats,nearest_rank
from tools import qualify_docker_adapter as baseline
from tools import qualify_docker_observation as lab
from tools.application_profiles import application_request

CONTROL_IMAGE='bkimminich/juice-shop@sha256:877fc77b12d72b42e486eb09b6b1711cc56514306d92006b284e7e7cf076a809'


class Control:
    """Stock independent Juice Shop control, no LLM key, loopback publication.

    Its ordinary owned bridge permits Desktop host publication. Egress is not
    an enforcement claim of this control. The adapter's bridge stays internal.
    """
    def __init__(self,port=23010):
        self.instance,self.cid,self.network=uuid.uuid4().hex,None,None
        self.origin,self.path='http://127.0.0.1:'+str(port),'/rest/products/search'
        self.expected=None
        if any(low<=port<=high for low,high in runtime.excluded_port_ranges()):raise RuntimeError('control port excluded by Windows')
        with socket.socket() as probe:probe.bind(('127.0.0.1',port))
        try:
            self.network=lab.run('docker','network','create','--label','io.chakravyuh.owner=local-poc',
                '--label','io.chakravyuh.instance='+self.instance,'adapter-control-'+self.instance[:12])
            self.cid=lab.run('docker','run','-d','--network',self.network,'--publish','127.0.0.1:'+str(port)+':3000',
                '--label','io.chakravyuh.owner=local-poc','--label','io.chakravyuh.instance='+self.instance,
                '--cap-drop','ALL','--security-opt','no-new-privileges:true','--pids-limit','256',
                '--cpus','0.5','--memory','512m','--memory-swap','512m','--restart','no',CONTROL_IMAGE)
            deadline=time.monotonic()+90
            self.readiness=[]
            while time.monotonic()<deadline:
                try:
                    status,_,raw,elapsed=application_request(self.origin,'GET',self.path)
                    self.readiness.append({'status':status,'elapsed_ms':elapsed})
                    if status==200:
                        self.expected=hashlib.sha256(raw).hexdigest()
                        break
                except Exception as error:self.readiness.append({'error':type(error).__name__})
                time.sleep(.25)
            else:raise RuntimeError('independent application control unavailable')
            self.binding=self.inspect()
            if not self.read()[1]:raise RuntimeError('control content not stable')
        except Exception:
            self.close()
            raise

    def inspect(self):
        info=lab.owned(self.cid,self.instance)
        if not info['State']['Running']:raise RuntimeError('independent control exited')
        return {'id':self.cid,'service':'control/juice-shop','image':info['Image'],'started_at':info['State']['StartedAt']}

    def read(self):
        status,_,raw,_=application_request(self.origin,'GET',self.path)
        correct=status==200 and hashlib.sha256(raw).hexdigest()==self.expected
        return status,correct,None if correct else 'control_response_mismatch'

    def close(self):
        errors=[]
        created=lab.run('docker','ps','-aq','--no-trunc','--filter','label=io.chakravyuh.instance='+self.instance).split()
        for cid in dict.fromkeys(([self.cid] if self.cid else [])+created):
            try:lab.owned(cid,self.instance);lab.run('docker','rm','-f',cid)
            except Exception as error:errors.append(type(error).__name__)
        networks=lab.run('docker','network','ls','-q','--no-trunc','--filter','label=io.chakravyuh.instance='+self.instance).split()
        for network in dict.fromkeys(([self.network] if self.network else [])+networks):
            try:
                info=json.loads(lab.run('docker','network','inspect',network))[0]
                if info['Labels'].get('io.chakravyuh.instance')!=self.instance or info['Labels'].get('io.chakravyuh.owner')!='local-poc':raise RuntimeError('control network owner differs')
                lab.run('docker','network','rm',network)
            except Exception as error:errors.append(type(error).__name__)
        result={'errors':errors,'remaining_containers':lab.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+self.instance).split(),
                'remaining_networks':lab.run('docker','network','ls','-q','--filter','label=io.chakravyuh.instance='+self.instance).split()}
        if errors or result['remaining_containers'] or result['remaining_networks']:raise RuntimeError('control cleanup incomplete')
        return result


def summarize(records,seconds):
    value=stats(records)
    value['p50_ns']=nearest_rank(value['latency_ns'],.5)
    value['throughput_per_second']=value['succeeded']/seconds
    return value


def block(application,control,adapter=None):
    """20 warm-ups +120 measured 1Hz slots; same control/instrumentation per arm."""
    control_warmup=Sampler('independent-control-warmup',control.read,max_slots=20,deadline_ns=2_000_000_000).start()
    control_sampler=None
    observer=None
    if adapter is not None:
        observer=Sampler('adapter-native-snapshot',adapter.observe_all,interval_ns=5_000_000_000,
                         deadline_ns=5_000_000_000).start()
    warmup=Sampler('application-read',application.read,max_slots=20,deadline_ns=2_000_000_000).start()
    counters=[];stop=threading.Event();worker=None;measured=None
    host_cpu=time.process_time_ns()
    try:
        warmup.wait_until(warmup.started_ns+20_000_000_000)
        warmup.stop()
        control_warmup.stop()
        counter_profile=copy.deepcopy(application.profile)
        counter_profile['containers']=[dict(row,service='app/'+row['service']) for row in counter_profile['containers']]
        counter_profile['containers'].append(control.inspect())
        if adapter is not None:counter_profile['containers']+=adapter.counters()
        worker=threading.Thread(target=baseline.native_counters,args=(counter_profile,stop,counters))
        worker.start()
        control_sampler=Sampler('independent-control-read',control.read,max_slots=120,deadline_ns=2_000_000_000).start()
        measured=Sampler('application-read',application.read,max_slots=120,deadline_ns=2_000_000_000).start()
        measured.wait_until(measured.started_ns+120_000_000_000)
    finally:
        warmup.stop()
        if measured is not None:measured.stop()
        control_warmup.stop()
        if control_sampler is not None:control_sampler.stop()
        if observer is not None:observer.stop()
        stop.set()
        if worker is not None:worker.join(timeout=20)
    if worker is not None and worker.is_alive():raise RuntimeError('pilot counter worker remains active')
    if measured is None:raise RuntimeError('measured pilot cohort not started')
    return {'warmup':warmup.records,'records':measured.records,'summary':summarize(measured.records,120),
            'control_warmup':control_warmup.records,'control_records':control_sampler.records,'control_summary':summarize(control_sampler.records,120),
            'observer_records':observer.records if observer else [],'native_counters':counters,
            'owner_instrumentation_cpu_ns':time.process_time_ns()-host_cpu,
            'resource_scope':'Docker cgroup counters include VM memory/cache; owner instrumentation CPU separately reported. No maximum-capacity claim.'}
