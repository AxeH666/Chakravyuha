"""Qualify one pre-scoped customer restriction and recovery on a fresh joined fixture."""

import argparse
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import agent_authority as authority, agent_recovery as recovery, agent_response as response
from chakravyuh import session_lab
from chakravyuh.agent_authority_runtime import AgentJournal
from chakravyuh.dashboard_lab import browser_pki
from chakravyuh.demo_proof import require
from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.operator_api import Account, Incident, OperatorAPI
from tools.agent_report_capture import read
from tools.agent_response_lab import Observations, OwnerTransport, RevokeTransport, scripted
from tools.qualify_docker_observation import write
from tools.qualify_stage5_joined import qualify
from tools.stage5_customer_evidence import DOMAIN, ROLES, verify


class CustomerEndpoint:
    def __init__(self, directory, audit_key):
        self.directory, self.key = directory, audit_key
        directory.mkdir(mode=0o700)
        self.pki = browser_pki(directory)
        self.context = ssl.create_default_context(cafile=str(self.pki / 'ca.crt'))
        self.tokens = {name: secrets.token_hex(32) for name in ROLES}

    @contextmanager
    def open(self, incident, broker, request_id, workflow):
        expires = time.time_ns() + 60_000_000_000
        accounts = [Account(name, sha256(self.tokens[name].encode()).hexdigest(), role,
                    frozenset() if name == 'foreign-approver' else frozenset({incident}), expires)
                    for name, role in ROLES.items()]
        scope = Incident(incident, lambda: {}, broker=broker, requests=frozenset({request_id}),
                         customer_workflow=workflow)
        api = OperatorAPI(self.directory, accounts=accounts, incidents=[scope], audit_key=self.key,
                          certificate=self.pki / 'server.crt', private_key=self.pki / 'server.key')
        results = {}
        try:
            api.start()

            def submit(label, actor, operation, status, state=None, *, operation_id=None, **fields):
                operation_id = operation_id or secrets.token_hex(16)
                headers = {'Authorization': 'Bearer ' + self.tokens[actor], 'Content-Type': 'application/json',
                           'X-Chakra-Request': '1'}
                body = canonical(dict(operation_id=operation_id, request_id=request_id, **fields))
                connection = http.client.HTTPSConnection('localhost', api.port, timeout=8, context=self.context)
                try:
                    connection.request('POST', f'/api/incidents/{incident}/{operation}', body=body, headers=headers)
                    reply = connection.getresponse()
                    value = json.loads(reply.read(32_769))
                    row = dict(actor=actor, operation=operation, operation_id=operation_id,
                               status=reply.status, reply=value)
                    results[label] = row
                finally:
                    connection.close()
                require(row['status'] == status and (state is None or value['state'] == state),
                        f'{workflow} customer control differs: {label}')
                return row

            yield submit
        finally:
            try:
                journal = api.journal(incident)
            finally:
                api.close()
            with socket.socket() as probe:
                require(probe.connect_ex(('127.0.0.1', api.port)) != 0, 'customer operator listener not closed')
            write(self.directory / f'{workflow}-http.json', results)
            write(self.directory / f'{workflow}-audit.json', journal)


def signed_approval(broker, request, signer, *, duration=30):
    return signed(dict(request_id=request, policy=broker.policy_id, challenge=broker.challenge,
                       expires_ns=time.time_ns() + duration * 1_000_000_000), signer, domain=broker.approval_domain)


def customer_action(endpoint, incident, broker, request, workflow, approver, transport, *, prior=None):
    request_actor = 'requester' if workflow == 'response' else 'recovery'
    other_actor = 'recovery' if workflow == 'response' else 'requester'
    approval_actor = 'response-approver' if workflow == 'response' else 'recovery-approver'
    wrong_approver = 'recovery-approver' if workflow == 'response' else 'response-approver'
    packet = signed_approval(broker, request, approver)
    write(endpoint.directory / f'{workflow}-approval.json', packet)
    with endpoint.open(incident, broker, request, workflow) as submit:
        submit('premature-approval', approval_actor, 'approve', 403, approval=packet)
        submit('wrong-request-role', other_actor, 'request', 403)
        submit('request', request_actor, 'request', 200, 'requested')
        submit('self-approval', request_actor, 'approve', 403, approval=packet)
        submit('foreign-owner', 'foreign-approver', 'approve', 403, approval=packet)
        submit('unapproved', request_actor, 'execute', 403)
        expired = signed_approval(broker, request, approver, duration=-1)
        submit('expired-approval', approval_actor, 'approve', 200, 'denied', approval=expired)
        if prior is not None:
            submit('approval-replay', wrong_approver, 'approve', 200, 'denied', approval=prior)
        require(transport.calls == 0, 'dispatch ran before separate approval')
        submit('approved', approval_actor, 'approve', 200, 'approved', approval=packet)
        submit('approval-already-used', approval_actor, 'approve', 403, approval=packet)
        submit('approver-dispatch', approval_actor, 'execute', 403)
        first = submit('uncertain-dispatch', request_actor, 'execute', 200, 'executing')
        repeated = submit('duplicate-operation', request_actor, 'execute', 200, 'executing',
                          operation_id=first['operation_id'])
        require(first == repeated and transport.calls == 1, 'uncertain operation dispatched again')
        submit('verified', request_actor, 'reconcile', 200, 'verified')
        submit('new-operation-no-redispatch', request_actor, 'execute', 200, 'verified')
        require(transport.calls == 1, 'read-only reconciliation or repeat dispatched again')
    return packet


def capture_trigger(native, investigation):
    denial = scripted(native, 'stage52-trigger', 'service-a', 'customer_b')
    wire = authentic(denial['observation'], native.observer.public_key())
    journal = AgentJournal(native.journal / 'decisions.sqlite', native.witness).entries()
    denied = [entry for entry in journal if entry['value']['decision']['correlation'] == wire['correlation']]
    require(len(denied) == 1 and wire['status'] == 403 and wire['protected_bytes'] == 0, 'trigger not denied')
    event = response.native_denial(denied[0], native.witness.public_key(), native.root_registry['value'],
                                   native.revision, time.time_ns())
    require(event['context']['request'] == digest(denial['packet'])
            and all(event['context'][field] == investigation[field] for field in ('root_task', 'agent', 'execution'))
            and event['context']['root_task'] == native.workers['service-a']['task'],
            'fresh denial and joined investigation refer to different agent authority')
    return denied[0], denial


def sibling_company(native, relay, phase):
    case = f'stage52-sibling-{phase}'
    operation = scripted(native, case, 'service-b', 'billing_b')
    binding = native.workers['service-b']
    check = relay(case, 'billing_b', binding)
    check(operation['dispatch'], operation['packet'], operation['observation'])
    return operation


def recovery_proposal(native, issuer, broker, restriction):
    template = issuer.prepare(restriction)
    replacement = signed(template['replacement_value'], native.owner, domain=authority.ROOT_DOMAIN)
    preparation = issuer.attest(template['candidate_id'], replacement)
    now = time.time_ns()
    grant = signed(dict(schema='agent-task-recovery-owner-v1', preparation_id=digest(preparation),
                        restriction_id=restriction, scope_id=template['scope_id'],
                        expected_roots=template['expected_roots'], broker_challenge=broker.challenge,
                        issuer_challenge=issuer.challenge, starts_ns=now, expires_ns=now + 45_000_000_000),
                   native.owner, domain=recovery.OWNER_DOMAIN)
    preparation_id, grant_id = broker.ingest(preparation), broker.ingest(grant)
    intent = dict(action=recovery.ACTION, restriction_id=restriction, preparation_id=preparation_id, grant_id=grant_id)
    return broker.propose(intent), preparation, grant


def run_customer(output, native, joined, investigation, relay):
    root = native.workers['service-a']
    sibling = native.workers['service-b']
    registry = session_lab.registry(native.manifest)
    keys = {name: Ed25519PrivateKey.generate() for name in ('restriction', 'recovery', 'issuer', 'response_approver',
                                                           'recovery_approver', 'effect', 'operator_api')}
    directory = output / 'customer'
    endpoint = CustomerEndpoint(directory, keys['operator_api'])
    native.credentials['retired-a'] = dict(native.credentials['service-a'])
    by_case = {run['case']: run for run in native.runs}
    old = authority.header(root['task'], by_case['root-a']['packet'])
    delegated = authority.header(root['task'], by_case['delegated-b']['packet'], native.delegation)
    allowed = authority.header(sibling['task'], by_case['root-b']['packet'])
    observed = Observations(native, registry, native.output, keys['effect'], root, old, delegated, allowed)
    store = response.TaskStore(native.policy, native.owner.public_key(), native.manifest['instance'])
    response_incident = joined.incident
    recovery_incident = digest([response_incident, 'recovery'])[:32]
    revoke = RevokeTransport(registry, native.output, drop=True)
    with ExitStack() as stack:
        restriction = response.AgentBroker(
            directory / 'response.sqlite', key=keys['restriction'], witness=native.witness.public_key(),
            operator=keys['response_approver'].public_key(), verifier=keys['effect'].public_key(), store=store,
            registry=revoke, policy_revision=native.revision, record_digests={r: digest(v) for r, v in native.records.items()},
            delegations={root['task']: native.delegation}, verify_effect=observed.restriction)
        stack.callback(restriction.close)
        denied, stimulus = capture_trigger(native, investigation['investigation'])
        evidence_id = restriction.ingest(denied)
        proposal = restriction.propose(dict(action='revoke_family', family=root['family'], instance=None,
                                            evidence_id=evidence_id))
        require(proposal['state'] == 'awaiting_approval', 'customer restriction approval required')
        restriction_id = proposal['request_id']
        approval = customer_action(endpoint, response_incident, restriction, restriction_id, 'response',
                                   keys['response_approver'], revoke)
        after_restriction = sibling_company(native, relay, 'restricted')

        issuer_directory = directory / 'issuer'
        issuer_directory.mkdir(mode=0o700)
        issuer = recovery.RecoveryIssuer(
            issuer_directory, key=keys['issuer'], broker_key=keys['recovery'].public_key(),
            operator_key=keys['recovery_approver'].public_key(), store=store, registry=registry, restriction=restriction)
        stack.callback(issuer.close)
        transport = OwnerTransport(issuer, native, native.output, partial=False)
        restoration = recovery.RecoveryBroker(
            directory / 'recovery.sqlite', key=keys['recovery'], issuer_key=keys['issuer'].public_key(),
            operator_key=keys['recovery_approver'].public_key(), verifier_key=keys['effect'].public_key(),
            store=store, restriction=restriction, transport=transport, verify_effect=observed.recovery)
        stack.callback(restoration.close)
        proposal, preparation, grant = recovery_proposal(native, issuer, restoration, restriction_id)
        require(proposal['state'] == 'awaiting_approval', 'customer recovery approval required')
        recovery_id = proposal['request_id']
        customer_action(endpoint, recovery_incident, restoration, recovery_id, 'recovery',
                        keys['recovery_approver'], transport, prior=approval)
        require(transport.delivered, 'replacement owner delivery not observed')
        after_recovery = sibling_company(native, relay, 'recovered')
        for name, broker in (('response', restriction), ('recovery', restoration)):
            write(directory / f'{name}-journal.json', broker.journal())
            write(directory / f'{name}-checkpoint.json', broker.journal_checkpoint())

    entries = joined.ingress_entries()
    require(entries, 'missing Twenty ingress after customer response and recovery')
    payload = dict(schema='stage5-customer-response-recovery-v1', source=investigation['source'],
                   joined_trust=investigation['trust_sha256'], root=investigation['investigation']['root_task'],
                   keys={name: key.public_key().public_bytes_raw().hex() for name, key in keys.items()},
                   response_incident=response_incident, recovery_incident=recovery_incident,
                   restriction_id=restriction_id, recovery_id=recovery_id,
                   trigger=denied, trigger_operation=stimulus, preparation=preparation, owner_grant=grant,
                   agent_decisions=AgentJournal(native.journal / 'decisions.sqlite', native.witness).entries(),
                   twenty_decisions=entries, sibling_operations=[after_restriction, after_recovery],
                   records=native.records, policy_revision=native.revision)
    # Pin private traces independently of the signed public decision sources.
    files = sorted(directory.glob('*.json'))
    files.extend(sorted(native.output.glob('*-proof.json')))
    files.extend(sorted(native.output.glob('*-verifier-*-native-registry.json')))
    files.append(native.output / 'observations.json')
    payload['captures'] = {str(path.relative_to(output)): sha256(path.read_bytes()).hexdigest() for path in files}
    envelope = signed(payload, native.owner, domain=DOMAIN)
    write(directory / 'evidence.json', envelope)
    return verify(output, digest(envelope))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    run = modes.add_parser('run')
    for name in ('clock-preflight', 'packages', 'upstream', 'output'):
        run.add_argument('--' + name, required=True, type=Path)
    check = modes.add_parser('verify')
    check.add_argument('directory', type=Path)
    check.add_argument('--trust-sha256', required=True)
    args = parser.parse_args()
    if args.mode == 'verify':
        print(json.dumps(verify(args.directory, args.trust_sha256), sort_keys=True))
        return 0
    result = qualify(args, follow_up=run_customer)
    print(json.dumps(result, sort_keys=True))
    return int(result['status'] != 'PASS')


if __name__ == '__main__':
    raise SystemExit(main())
