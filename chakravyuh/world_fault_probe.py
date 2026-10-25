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
            script="""import socket,time
# Owner fault injection simulates arbitrary code in this exact decoy. It
# tight-loops the owner listener (microsecond dial cadence vs the worker's
# 25 ms poll) and, once accepted, answers then dribbles the body past the
# owner's 3 s deadline (24 bytes x 0.25 s), so the owner cannot be held
# longer. SIGSTOP to container PID 1 is not honored on this WSL2/Docker
# Desktop dev host (see LIMITATIONS.md); PR25 re-validates signal-based
# stop on standard Linux. The marker in writable tmpfs is positive evidence
# that this hostile, not the legitimate worker, won the accept slot.
deadline=time.monotonic()+60
while time.monotonic()<deadline:
 c=socket.socket(socket.AF_UNIX)
 if c.connect_ex('/ingress/world.sock')==0:
  try:
   handle=open('/work/hostile-accepted','w');handle.write('delivered');handle.close()
   c.settimeout(5);c.recv(4096)
   c.settimeout(1);c.sendall(b'HTTP/1.0 503 Unknown\\r\\nContent-Length: 24\\r\\n\\r\\n')
   for _ in range(24):c.sendall(b' ');time.sleep(.25)
  except OSError:pass
 c.close()
"""
            runtime.ensure_owned(m,d['container_id'])
            subprocess.run(['docker','exec','-d',d['container_id'],'python','-c',script],check=True)
            # Bounded race: the hostile wins its accept slot when its tight
            # dials beat the worker's 25 ms poll. Worker-won attempts are
            # recorded and retried; the decoy is stopped only after a hostile
            # drip was actually delivered and the owner stayed bounded.
            time.sleep(.3)
            attempts=[];decisive=None
            for n in range(1,13):
                if n>1:time.sleep(.15)
                # Clear any prior attempt's marker first so a hostile
                # classification can only rest on THIS attempt's delivery
                # evidence, never a stale file from an earlier attempt.
                runtime.run('docker','exec',d['container_id'],'sh','-c','rm -f /work/hostile-accepted')
                began=time.monotonic();outcome={}
                def request():
                    try:world_lab.request(m,d,'GET','/worlds/'+m['world_version']);outcome['accepted']=True
                    except Exception as error:outcome['error']=type(error).__name__
                thread=threading.Thread(target=request,daemon=True);thread.start()
                thread.join(timeout=5)
                outcome['elapsed_ms']=(time.monotonic()-began)*1000
                # Only a hostile drip forces the owner to run to its absolute
                # 3 s deadline; a legitimate worker answer or a hard failure
                # both complete well before 2.5 s.
                hostile=not outcome.get('accepted') and not thread.is_alive() and outcome['elapsed_ms']>=2500
                if hostile:
                    outcome['hostile_marker']=runtime.run('docker','exec',d['container_id'],'sh','-c',
                        'test -f /work/hostile-accepted && echo delivered || echo absent')
                else:
                    outcome['hostile_marker']='skipped'
                attempts.append(dict(outcome,attempt=n))
                if hostile and outcome['hostile_marker']=='delivered':
                    stopped=trap_lab.stop(m,'decoy',d['id'])
                    outcome['stop']=stopped['outcome']
                    outcome['stop_total_ms']=(time.monotonic()-began)*1000
                    attempts[-1]=dict(outcome,attempt=n)
                    decisive=outcome
                    break
            report['drip']={'attempts':attempts,'final':decisive}
            check('drip_cannot_extend_owner_deadline',decisive is not None and not decisive.get('accepted')
                  and decisive['hostile_marker']=='delivered' and decisive['elapsed_ms']<4000)
            check('stop_progresses_while_peer_would_still_drip',decisive is not None
                  and decisive.get('stop')=='RUNTIME_STOP_VERIFIED' and decisive['stop_total_ms']<6500)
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
                script="""import os,json,sys
results={}
for name,action in (
 ('file',lambda:open('/ingress/tiny-test-file','wb').close()),
 ('symlink',lambda:os.symlink(sys.argv[1],'/ingress/world.sock')),
 ('chmod',lambda:os.chmod('/ingress',0o777))):
 try:action();results[name]=0
 except OSError as e:results[name]=e.errno
with open('/work/positive-file','wb') as f:f.write(b'synthetic')
results['tmpfs_positive']=os.path.getsize('/work/positive-file')==9
print(json.dumps(results))
"""
                observed=json.loads(runtime.run('docker','exec',d['container_id'],'python','-c',script,str(endpoint)))
                report['read_only_ingress']=observed
                check('bounded_regular_file_symlink_and_chmod_denied',all(observed[name]==30 for name in ('file','symlink','chmod'))
                      and observed['tmpfs_positive'])
                check('normal_reverse_world_after_denials',world_lab.request(m,d,'GET','/worlds/'+m['world_version'])[0]==200)
                refused=observed['symlink']==30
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
            # Operator-side permission fault; the decoy itself cannot chmod RO ingress.
            (Path(m['state_dir'])/'world-ingress').chmod(0o777)
            try:world_lab.request(m,d,'GET','/worlds/'+m['world_version']);refused=False
            except runtime.RuntimeFailure:refused=True
            check('unsafe_ingress_refuses_requests',refused)
            stopped=trap_lab.stop(m,'decoy',d['id'])
            check('owner_directory_mode_fault_cannot_block_stop',stopped['outcome']=='RUNTIME_STOP_VERIFIED')
            (Path(m['state_dir'])/'world-ingress').chmod(0o700)
        finally:cleanup(m,d)
        check('source_inputs_unchanged',inputs()==report['source_inputs'])
        report['result']='PASS'
    except Exception as error:
        report['error_type']=type(error).__name__
        report['diagnostic']=traceback.format_exc()
    return report


if __name__=='__main__':
    result=run();print(json.dumps(result,indent=2));raise SystemExit(0 if result['result']=='PASS' else 1)
