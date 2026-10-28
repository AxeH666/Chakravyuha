"""Native registered-lifetime failures using the existing signed LP04 harness.

Real DB/Vault effects and locks, private observer only. Not a latency cohort.
No failed observation is removed and no original R0 capture is overwritten.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys

import psycopg

sys.path.insert(0, str(Path.cwd()))
sys.path.insert(0, str(Path(__file__).resolve().parent/'lp04'))
import integration_probe as existing
from chakravyuh import business_lab, resource_lab, session_lab
from chakravyuh.resource_validation import runtime_logs


class Cleanup(existing.Integration):
    PHASES = ('cleanup', 'unknown_fence')
    CASES = (('registered','drop',0), ('capability_committed','drop',0),
             ('accessor_committed','drop',0), ('prepared','drop',0),
             ('serialization','malform',0), ('backend_reply','drop',1),
             ('receipt_reply','malform',1), ('transit_reply','malform',1),
             ('output','drop',1))

    def __init__(self, lifetimes, trials):
        super().__init__(lifetimes, trials)
        original = self.observer/'runtime_observer.py'
        original.rename(self.observer/'lp04_runtime_observer.py')
        original.write_bytes(Path(__file__).with_name('r1_runtime_observer.py').read_bytes())
        original.chmod(0o600)
        self.report.update(component='r1-native-operation-cleanup',
            planned_fault_cases=len(self.CASES), r1_cases=[],
            data_sha256_before_workload={name:hashlib.sha256((self.state/name).read_bytes()).hexdigest()
                for name in ('plaintext-oracle.json','baseline-records.json')},
            r1_tool_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in
                (Path(__file__), Path(__file__).with_name('r1_runtime_observer.py'),
                 Path(existing.__file__), Path(existing.__file__).with_name('runtime_observer.py'))},
            qualification='Focused native R1 fault proof; full revocation/containment counts are separate')

    def operation(self, family):
        with self.registry.connect() as db:
            rows=db.execute('SELECT id,closed_at,resources FROM sessions.operations WHERE family=%s ORDER BY opened_at',
                            (family,)).fetchall()
        if len(rows)!=1:
            raise RuntimeError('one exact fault operation required')
        return rows[0]

    def native(self, operation):
        with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
            cap=db.execute('SELECT used,closed FROM business.capabilities WHERE operation=%s',(operation,)).fetchone()
            receipts=db.execute('SELECT count(*) FROM business.receipts WHERE operation=%s',(operation,)).fetchone()[0]
        return dict(capability=list(cap) if cap else None, receipts=receipts)

    def copied(self, family):
        return [json.loads(p.read_text()) for p in (self.observer/'witnesses').glob('*.json')
                if json.loads(p.read_text()).get('family')==family]

    def cleanup(self):
        legitimate=self.login('user-b')
        self.exact(legitimate,'customer_b',label='cleanup_legitimate_before')
        for point, action, expected_receipts in self.CASES:
            credential=self.login('user-a')
            event_id=self.arm(point,action)
            # Arm one request at a time: the shared fault point must not be
            # consumed by a benign request. The separate native barrier case
            # proves legitimate overlap after the exact fault is claimed.
            status,value,_=self.call('user-a','customer_a',credential=credential,test='r1_'+point)
            event=self.event(event_id)
            row=self.operation(credential['family']); operation=row['id']
            native=self.native(operation)
            witnesses=self.copied(credential['family'])
            replay=[self.decrypt(w['token']) for w in witnesses]
            # Normal completion is inventory-managed: copied leaves may remain
            # live under accepted v1.2 until verified family closure. Do not
            # demand vault_closed or silently relabel this as replay prevention.
            closure=self.revoke(credential)
            denied=[self.decrypt(w['token']) for w in witnesses]
            closed_at=row['closed_at']
            # Repeated existing native reconciliation must preserve terminal
            # time and receipt count. No direct writes to closed_at are allowed.
            reconciled=[resource_lab.reconcile(self.manifest,operation) for _ in range(2)]
            final=self.operation(credential['family']); after=self.native(operation)
            cap_expected=None if point=='registered' else [bool(expected_receipts),True]
            checks=dict(failed_without_protected_output=status==503 and 'record' not in value,
                exact_operation=event.get('operation',operation)==operation,
                terminal=bool(closed_at) and row['resources'].get('phase')=='closed'
                    and row['resources'].get('operation_complete') is True
                    and row['resources'].get('credential_state')=='inventory_managed'
                    and 'vault_closed' not in row['resources'],
                native_fence=native==dict(capability=cap_expected,receipts=expected_receipts),
                idempotent=final['closed_at']==closed_at and native==after,
                copied_positive=len(witnesses)==(0 if point in ('registered','capability_committed') else 1)
                    and all(r[0]==200 and r[1] for r in replay),
                post_revoke_denied=all(r[0]==403 and not r[2] for r in denied))
            for name,passed in checks.items():self.checks['r1_'+point+'_'+name]=passed
            self.report['r1_cases'].append(dict(point=point,action=action,status=status,checks=checks,
                operation=operation,native_before=native,native_after=after,
                copied_before_revoke=[r[0] for r in replay],copied_after_revoke=[r[0] for r in denied],
                witnessed_handles=len(witnesses),closure=closure,reconciliation=reconciled))
            self.exact(legitimate,'customer_b',label='cleanup_legitimate_after_'+point)
        self.checks['r1_all_planned_fault_cases_executed']=len(self.report['r1_cases'])==len(self.CASES)
        self.report['legitimate_terminal_closure']=self.revoke(legitimate)

    def unknown_fence(self):
        legitimate=self.login('user-b');self.exact(legitimate,'customer_b',label='unknown_fence_control')
        credential=self.login('user-a')
        event_id=self.arm('backend_reply','pause')
        with ThreadPoolExecutor(max_workers=1) as pool:
            request=pool.submit(self.call,'user-a','customer_a',credential=credential,test='r1_native_fence_lock_timeout')
            event=self.event(event_id);operation=event['operation']
            with psycopg.connect(**business_lab.db_config(self.manifest)) as db:
                # Hold the actual capability row only after the real effect and
                # receipt committed. Both native fence attempts must time out.
                cap=db.execute('SELECT used,closed FROM business.capabilities WHERE operation=%s FOR UPDATE',
                               (operation,)).fetchone()
                if cap!=(True,False):raise RuntimeError('committed effect before blocking fence required')
                overlapping=not request.done()
                self.exact(legitimate,'customer_b',label='legitimate_during_paused_registered_request')
                self.checks['r1_legitimate_overlaps_registered_target']=overlapping and not request.done()
                (self.observer/'release').write_text('release')
                status,value,_=request.result(timeout=10)
                pending=self.operation(credential['family'])
                self.exact(legitimate,'customer_b',label='legitimate_during_unknown_fence')
        revoke_status,revoke_result,_=session_lab.request(self.manifest,'POST','/revoke',
            body={'family':credential['family']},identity='operator')
        denied_status,_,_=self.call('user-a','customer_a',credential=credential,test='unknown_fence_family_denied')
        reconciled=[resource_lab.reconcile(self.manifest,operation) for _ in range(2)]
        native=self.native(operation);final=self.operation(credential['family'])
        closure=self.revoke(credential)
        witnesses=self.copied(credential['family']);denied=[self.decrypt(w['token']) for w in witnesses]
        logs=runtime_logs(self)
        # Closed metadata must distinguish the request's failed native fence
        # and its failed cleanup, without relying on application error text.
        dual=[]
        for line in logs.splitlines():
            if '"event": "operation_cleanup_failed"' not in line:continue
            try:entry=json.loads(line[line.index('{'):])
            except (ValueError,IndexError):continue
            if entry.get('operation_id')==operation:dual.append(entry)
        self.checks['r1_unknown_native_fence_stays_pending']=(status==503 and 'record' not in value
            and pending['closed_at'] is None and pending['resources'].get('phase')!='closed')
        self.checks['r1_unknown_family_revocation_remains_unconfirmed']=(revoke_status==200
            and revoke_result.get('registry_state')=='revoking' and revoke_result.get('active_operations')==1
            and denied_status==403)
        self.checks['r1_dual_native_fence_failures_separately_recorded']=any(
            r.get('primary',{}).get('type')=='LockNotAvailable' and
            r.get('cleanup',{}).get('type')=='LockNotAvailable' for r in dual)
        self.checks['r1_reconciliation_closes_once_without_duplicate_effect']=(bool(final['closed_at'])
            and final['resources'].get('phase')=='closed' and native==dict(capability=[True,True],receipts=1)
            and len(witnesses)==1 and all(r[0]==403 and not r[2] for r in denied))
        self.report['unknown_fence']=dict(operation=operation,status=status,native=native,
            revoke_state=revoke_result.get('registry_state'),denied_while_pending=denied_status,
            recovery=reconciled,closure=closure,dual_failures=dual,copied_after_recovery=[r[0] for r in denied])
        self.exact(legitimate,'customer_b',label='legitimate_after_unknown_fence')
        self.report['unknown_legitimate_closure']=self.revoke(legitimate)

    def execute(self, phases=None):
        self.report['requested_phases']=list(phases or self.PHASES)
        result=super().execute(phases)
        self.checks['r1_data_files_unchanged']=all(hashlib.sha256((self.state/name).read_bytes()).hexdigest()==digest
            for name,digest in result['data_sha256_before_workload'].items())
        result['r1_fault_matrix_complete']=(result.get('component_result')=='PASS'
            and result['requested_phases']==list(self.PHASES)
            and len(result['r1_cases'])==len(self.CASES) and 'unknown_fence' in result
            and all(self.checks.values()))
        if not self.checks['r1_data_files_unchanged']:
            result['component_result']='FAIL'
        artifacts=[self.state/name for name in ('manifest.json','integration-error.private',
            'integration-runtime.private','integration-report.private.json')]
        artifacts.extend(self.observer.rglob('*.json'))
        result['private_artifact_sha256']={str(p.relative_to(self.state)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in artifacts if p.is_file()}
        return result


if __name__=='__main__':
    existing.Integration=Cleanup
    raise SystemExit(existing.main())
