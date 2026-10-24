"""Bounded hostile owned-decoy regressions for reviewer findings R14-01..03."""
import json
import socket
import subprocess
import threading
import time
import traceback
import uuid
from pathlib import Path

from chakravyuh import runtime, trap_lab, trap_registry, world_lab
from chakravyuh.resource_probe import inputs


def run():
    report={'result':'FAIL','source_inputs':inputs(),'checks':{},'fixtures':[]}
    def check(name,result):
        report['checks'][name]=bool(result)
        if not result:raise runtime.RuntimeFailure('world fault regression: '+name)
    def fixture():
        m=world_lab.bootstrap('chakravyuh-world-fault-'+uuid.uuid4().hex[:8]);d=world_lab.create(m)
        report['fixtures'].append({'project':m['project']})
        return m,d
    def cleanup(m,d):
        entry=trap_registry.latest(trap_registry.read(m),'decoy')
        if entry['action']=='started':trap_lab.stop(m,'decoy',d['id'])
        trap_lab.remove(m,'decoy',d['id'])
        remaining=runtime.run('docker','ps','-aq','--filter','label=io.chakravyuh.instance='+m['instance']).split()
        report['fixtures'][-1]['remaining']=remaining
        check('cleanup_'+m['project'],not remaining)
    try:
        m,d=fixture()
        try:
            check('positive_world_before_drip',world_lab.request(m,d,'GET','/worlds/'+m['world_version'])[0]==200)
            script="""import socket,time,os
os.unlink('/ingress/world.sock')
s=socket.socket(socket.AF_UNIX);s.bind('/ingress/world.sock');os.chmod('/ingress/world.sock',0o600);s.listen(1)
open('/ingress/ready','w').close()
c,_=s.accept();c.recv(4096);c.sendall(b'HTTP/1.0 503 Unknown\\r\\nContent-Length: 24\\r\\n\\r\\n')
open('/ingress/sending','w').close()
try:
 for i in range(24):c.sendall(b' ');time.sleep(.25)
except OSError:pass
c.close();s.close()
"""
            runtime.ensure_owned(m,d['container_id'])
            subprocess.run(['docker','exec','-d',d['container_id'],'python','-c',script],check=True)
            root=Path(m['state_dir'])/'world-ingress'
            def wait_file(name):
                until=time.monotonic()+4
                while not (root/name).exists():
                    if time.monotonic()>until:raise TimeoutError('native hostile fixture readiness')
                    time.sleep(.02)
            wait_file('ready');began=time.monotonic();outcome={}
            def request():
                try:world_lab.request(m,d,'GET','/worlds/'+m['world_version']);outcome['accepted']=True
                except Exception as error:outcome['error']=type(error).__name__
                outcome['elapsed_ms']=(time.monotonic()-began)*1000
            thread=threading.Thread(target=request,daemon=True);thread.start();wait_file('sending')
            stopped=trap_lab.stop(m,'decoy',d['id']);thread.join(timeout=1)
            report['drip']={**outcome,'stop_total_ms':(time.monotonic()-began)*1000,'stop_outcome':stopped['outcome']}
            check('drip_cannot_extend_owner_deadline',not thread.is_alive() and not outcome.get('accepted') and outcome['elapsed_ms']<4000)
            check('stop_progresses_while_peer_would_still_drip',stopped['outcome']=='RUNTIME_STOP_VERIFIED'
                  and report['drip']['stop_total_ms']<6500)
        finally:cleanup(m,d)
        m,d=fixture()
        try:
            root=Path(m['state_dir']);endpoint=root/'outside-ingress.sock'
            peer=socket.socket(socket.AF_UNIX);peer.bind(str(endpoint));endpoint.chmod(0o600);peer.listen(2)
            def positive():
                client=socket.socket(socket.AF_UNIX);client.settimeout(.5);client.connect(str(endpoint))
                conn,_=peer.accept();client.sendall(b'positive');result=conn.recv(8)==b'positive';conn.close();client.close()
                return result
            try:
                check('foreign_peer_reachable_before',positive())
                script="import os,sys;os.unlink('/ingress/world.sock');os.symlink(sys.argv[1],'/ingress/world.sock')"
                subprocess.run(['docker','exec',d['container_id'],'python','-c',script,str(endpoint)],check=True)
                try:world_lab.request(m,d,'GET','/worlds/'+m['world_version']);refused=False
                except runtime.RuntimeFailure:refused=True
                peer.settimeout(.2)
                try:conn,_=peer.accept();conn.close();received=True
                except TimeoutError:received=False
                check('hostile_symlink_never_contacts_foreign_peer',refused and not received)
                check('foreign_peer_reachable_after',positive())
            finally:peer.close();endpoint.unlink()
        finally:cleanup(m,d)
        m,d=fixture()
        try:
            try:trap_lab.create(m,'controlled-agent');refused=False
            except runtime.RuntimeFailure:refused=True
            check('wrong_slot_refused_without_deleting_decoy',refused and trap_lab.observe(m,d)['State']['Running'])
            check('original_world_still_serves_after_rejection',world_lab.request(m,d,'GET','/worlds/'+m['world_version'])[0]==200)
        finally:cleanup(m,d)
        check('source_inputs_unchanged',inputs()==report['source_inputs'])
        report['result']='PASS'
    except Exception as error:
        report['error_type']=type(error).__name__
        report['diagnostic']=traceback.format_exc()
    return report


if __name__=='__main__':
    result=run();print(json.dumps(result,indent=2));raise SystemExit(0 if result['result']=='PASS' else 1)
