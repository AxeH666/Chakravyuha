"""Explicit live DRONA selection using the existing bounded transport and ledger.

No retry, alternate provider, authority grant, or ledger reset. Construction and
preflight make no provider call; assess makes at most one attempt.
"""
import os
from pathlib import Path
from chakravyuh import backup_store as files, drona_evaluation, exhibition_live
from chakravyuh.drona import Drona
from chakravyuh.drona_transport import Budget, ChatCompletions, load_configuration


class LiveAnalysis:
    def __init__(self, root):
        self.root=files.private(Path(root).absolute(),directory=True)
        self.fd=None;self.budget=None;self.used=False
        try:
            self.config=load_configuration(self.root/'live-config.json')
            if self.config['provider']=='local-protocol-fixture':
                raise ValueError('local protocol fixtures cannot be labelled live DRONA')
            files.private(Path(self.config['secret_file']))
            self.fd=drona_evaluation.lease(self.root)
            self.budget=Budget(self.root/'usage.sqlite',self.config)
            self.before=exhibition_live._snapshot(self.budget)
            if self.before['pending_attempts'] or self.before['halt_reason']:
                raise ValueError('provider ledger pending or halted')
            if (self.before['attempts']>=self.config['max_calls'] or
                self.before['reserved_nano_usd']+self.config['cost_policy']['reservation_nano_usd']>
                    self.config['cost_policy']['limit_nano_usd']):
                raise ValueError('existing provider budget exhausted')
        except Exception:
            self.close();raise

    def assess(self, sources, observations, markers):
        if self.used:raise ValueError('one live analysis per invocation; no retry')
        self.used=True
        analysis=Drona(sources,transport=ChatCompletions(self.config,self.budget),
                       provider=self.config['provider'],model=self.config['model']).analyze(observations)
        after=exhibition_live._snapshot(self.budget)
        attempt=after['attempts'] if after['attempts']==self.before['attempts']+1 else None
        receipt=exhibition_live._receipt_summary(self.budget,attempt)
        scan=exhibition_live.response_secret_scan(analysis,self.budget,attempt,markers)
        verified=bool(attempt is not None and receipt and receipt['http_status']==200
                      and receipt['provider_response_received'] is True
                      and receipt['worker_cleanup_verified'] is True
                      and analysis.get('status')=='analysis_only'
                      and scan==0 and not after['pending_attempts'] and not after['halt_reason'])
        if not verified:
            # Any unverified provider text stays only in restrictive ledger evidence.
            # A zero-match scan alone is not enough: the receipt must also verify.
            reason=('secret scan failed or unavailable' if scan != 0
                    else 'analysis or receipt unverified')
            analysis=dict(status='analysis_unavailable',provider=self.config['provider'],model=self.config['model'],
                provider_response_received=bool(receipt and receipt.get('provider_response_received')),
                narrative='Live provider output withheld: '+reason+'.',
                uncertainty='No recommendation accepted. Original response retained privately.',
                evidence_ids=[],recommendations=[],proposed_recommendations=[],rejected_recommendations=[],
                recommendations_are_authority=False,narrative_verified=False)
        return analysis,dict(mode='LIVE_PROVIDER',provider=self.config['provider'],model=self.config['model'],
            endpoint=self.config['endpoint'],calls=1 if attempt else 0,receipt=receipt,
            budget_before=self.before,budget_after=after,secret_output_matches=scan,
            live_analysis_verified=verified)

    def close(self):
        if self.budget:self.budget.close();self.budget=None
        if self.fd is not None:os.close(self.fd);self.fd=None
