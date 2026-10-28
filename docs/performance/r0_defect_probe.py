"""Reproduce R1/R2 defects on native isolated fixtures, not acceptance PASS.

Uses the existing LP04 private fault overlay, shared lease, signed capture and
exact cleanup. History preloading is explicitly synthetic boundary testing,
not evidence of 4,096 real issued tokens or long-running service qualification.
"""
import hashlib
import json
from pathlib import Path
import sys
import uuid
import psycopg

sys.path.insert(0,str(Path.cwd()))
sys.path.insert(0,str(Path(__file__).resolve().parent/'lp04'))
import integration_probe as existing
from chakravyuh import resource_lab, session_lab
from chakravyuh.credential_inventory import MAX_HISTORY


class Defects(existing.Integration):
    PHASES = ('preparation_orphan','history_exhaustion')

    def __init__(self,lifetimes,trials):
        super().__init__(lifetimes,trials)
        self.report.update(component='r0-native-defect-reproduction',
            purpose='PASS means known defects reproduced; product acceptance remains INCOMPLETE',
            r0_tool_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in
                (Path(__file__),Path(existing.__file__),
                 Path(existing.__file__).with_name('runtime_observer.py'))})

    def preparation_orphan(self):
        legitimate=self.login('user-b')
        self.exact(legitimate,'customer_b',label='preparation_fault_legitimate_before')
        credential=self.login('user-a')
        event_id=self.arm('accessor_committed','drop')
        status,_,_=self.call('user-a','customer_a',credential=credential,
                             test='preparation_reply_loss')
        event=self.event(event_id)
        auth=json.loads((self.observer/'mint-witness.json').read_text())
        before=self.decrypt(auth['client_token'])
        with self.registry.connect() as db:
            rows=db.execute('SELECT id,closed_at,resources FROM sessions.operations '
                            'WHERE family=%s ORDER BY opened_at',(credential['family'],)).fetchall()
        revoke_status,revoke_result,_=session_lab.request(self.manifest,'POST','/revoke',
            body={'family':credential['family']},identity='operator')
        during=self.decrypt(auth['client_token'])
        self.exact(legitimate,'customer_b',label='preparation_fault_legitimate_during')
        self.checks['preparation_failure_leaves_native_operation_open']=(status==503
            and len(rows)==1 and rows[0]['id']==event['operation'] and rows[0]['closed_at'] is None)
        self.checks['orphan_blocks_confirmed_revoke_and_leaf_remains_live']=(
            revoke_status==200 and revoke_result.get('registry_state')=='revoking'
            and revoke_result.get('active_operations')==1 and before[0]==during[0]==200
            and before[1] and during[1])
        # Existing operator protocol, never a direct write to closed_at.
        reconciled=resource_lab.reconcile(self.manifest,event['operation'])
        after=self.decrypt(auth['client_token'])
        with self.registry.connect() as db:
            final=db.execute('SELECT closed_at,resources FROM sessions.operations WHERE id=%s',
                             (event['operation'],)).fetchone()
        self.checks['existing_reconciliation_fences_orphan_and_live_leaf']=(
            bool(final['closed_at']) and final['resources'].get('phase')=='closed'
            and after[0]==403 and not after[2])
        self.report['preparation_orphan']={'request_status':status,'operation':event['operation'],
            'pending_before':sum(r['closed_at'] is None for r in rows),
            'revoke_http_status':revoke_status,'revoke_state':revoke_result.get('registry_state'),
            'active_operations':revoke_result.get('active_operations'),
            'copied_leaf_status_before':before[0],'copied_leaf_status_after_revoke_attempt':during[0],
            'copied_leaf_status_after_reconciliation':after[0],
            'reconciliation':reconciled,'defect_status':'OPEN'}
        self.revoke(credential)
        self.revoke(legitimate)

    def history_exhaustion(self):
        legitimate=self.login('user-a')
        self.exact(legitimate,label='history_warm_positive')
        seeded=[]
        try:
            with self.registry.connect() as db:
                before=db.execute('SELECT count(*) AS n FROM sessions.crypto_handles').fetchone()['n']
                template=db.execute("SELECT * FROM sessions.crypto_handles WHERE phase='closed' "
                                    'ORDER BY created_at LIMIT 1').fetchone()
                if template is None or before>=MAX_HISTORY:
                    raise RuntimeError('history seed precondition missing')
                seeded=[uuid.uuid4().hex for _ in range(MAX_HISTORY-before)]
                # Copies refer to already closed real authority; distinct row IDs
                # represent synthetic history only, with no new Vault mint.
                for identifier in seeded:
                    db.execute('INSERT INTO sessions.crypto_handles '
                        '(id,family,epoch,resource,action,parent,accessor,phase,closed_at) '
                        "VALUES(%s,%s,%s,%s,%s,%s,%s,'closed',clock_timestamp())",
                        (identifier,template['family'],template['epoch'],template['resource'],
                         template['action'],template['parent'],template['accessor']))
            self.exact(legitimate,label='history_at_ceiling_warm_family')
            fresh=self.login('user-a')
            status,_,_=self.call('user-a','customer_a',credential=fresh,test='history_at_ceiling_new_family')
            with self.registry.connect() as db:
                counts=db.execute("SELECT count(*) AS total,count(*) FILTER(WHERE phase<>'closed') AS live "
                                  'FROM sessions.crypto_handles').fetchone()
            self.checks['closed_history_ceiling_refuses_new_issuance']=(
                counts['total']==MAX_HISTORY and counts['live']<128 and status==503)
            self.report['history_exhaustion']={'bound':MAX_HISTORY,'original_rows':before,
                'synthetic_closed_rows':len(seeded),'total_after':counts['total'],
                'live_after':counts['live'],'new_family_status':status,
                'evidence_class':'seeded boundary test, not lifetime issuance/soak proof',
                'defect_status':'OPEN'}
        finally:
            # Delete only this probe's explicit synthetic IDs; never real history.
            if seeded:
                # The runtime session role correctly lacks DELETE. Only the
                # fixture owner removes this probe's synthetic rows; no role
                # grant or product permission changes are made.
                with psycopg.connect(host=str(self.state/'pgsocket'),dbname='chakra',
                        user='postgres',password=(self.state/'admin.password').read_text().strip(),
                        connect_timeout=2,options='-c statement_timeout=1000 -c lock_timeout=500') as db:
                    removed=db.execute("DELETE FROM sessions.crypto_handles WHERE id=ANY(%s) AND phase='closed'",
                                       (seeded,)).rowcount
                self.checks['synthetic_history_cleanup_exact']=removed==len(seeded)
        self.restart()  # Existing recovery closes the refused request's operation.
        recovered=self.login('user-a')
        self.exact(recovered,label='history_after_exact_seed_cleanup')
        self.revoke(recovered)

    def execute(self,phases=None):
        report=super().execute(phases)
        artifacts=[self.state/name for name in ('manifest.json','integration-error.private',
                   'integration-runtime.private','integration-report.private.json')]
        artifacts.extend(self.observer.rglob('*.json'))
        report['private_artifact_sha256']={str(p.relative_to(self.state)):
            hashlib.sha256(p.read_bytes()).hexdigest() for p in artifacts if p.is_file()}
        return report


if __name__=='__main__':
    existing.Integration=Defects
    raise SystemExit(existing.main())
