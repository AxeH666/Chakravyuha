"""One-shot live exhibition chain under an explicitly selected ledger root.

The default root is the historical OpenRouter ledger; `--root` selects a
provider-specific ignored root. Sequence: seven real layer effects/denials -> bounded signed evidence -> one
live DRONA assessment -> an evidence-bound recommendation -> the existing
independent broker -> a separate (fixture) operator signature -> fresh native
verification of the scoped effect. DRONA and its provider have no approval or
execution authority; the model never sees raw evidence, credentials or the
operator key.

One invocation reserves at most one paid attempt. There is no retry: an
unavailable or non-actionable model reply is retained as an incomplete result.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import time
import traceback
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import (backup_store as files, business_lab, escape_lab,
                        exhibition as exhibition_lib, guarded_target,
                        resource_lab, runtime, session_lab, world_lab)
from chakravyuh.drona import Drona, Source, STATUS_FIELDS, request_actions
from chakravyuh.drona_transport import Budget, ChatCompletions, load_configuration
from chakravyuh.evidence import canonical
from chakravyuh.response_broker import APPROVAL_DOMAIN, Broker, POLICY_ID
from chakravyuh.response_lab import RevocationVerifier
from chakravyuh.router import Eligibility, Router
from chakravyuh.router_lab import DecisionLog, RoutingService
from chakravyuh.treasury import EVENT_DOMAIN, Treasury, TreasuryEvents

ROOT = runtime.ROOT / '.local' / 'drona' / 'openrouter2'
OBSERVATION_DOMAIN = b'CHAKRAVYUH-EXHIBITION-OBSERVATION-v1\0'
REPORT_DOMAIN = b'CHAKRAVYUH-EXHIBITION-LIVE-REPORT-v1\0'
ACTION_PRIORITY = ('stop_instance', 'quarantine_instance', 'revoke_family')
SOURCE = (
    'chakravyuh/exhibition_live.py', 'chakravyuh/exhibition.py',
    'chakravyuh/guarded_target.py', 'chakravyuh/escape_lab.py',
    'chakravyuh/escape_policy.py', 'chakravyuh/escape_registry.py',
    'chakravyuh/trap_lab.py', 'chakravyuh/trap_registry.py',
    'chakravyuh/treasury.py', 'chakravyuh/router_lab.py', 'chakravyuh/router.py',
    'chakravyuh/world_lab.py', 'chakravyuh/sessions.py',
    'chakravyuh/business_lab.py', 'chakravyuh/business.py',
    'chakravyuh/authorization_lab.py', 'chakravyuh/runtime.py',
    'chakravyuh/resource_lab.py', 'chakravyuh/session_lab.py',
    'chakravyuh/evidence.py', 'chakravyuh/drona.py',
    'chakravyuh/drona_transport.py', 'chakravyuh/drona_receipts.py',
    'chakravyuh/drona_cost.py', 'chakravyuh/credential_inventory.py',
    'chakravyuh/backup_store.py', 'chakravyuh/drona_evaluation.py',
    'chakravyuh/drona_cohort.py', 'chakravyuh/drona_native.py',
    'chakravyuh/resource_vault.py',
    'chakravyuh/resource_access.py', 'chakravyuh/response_broker.py',
    'chakravyuh/response_lab.py', 'chakravyuh/evidence_lab.py',
    'runtime/network_guard.py', 'runtime/world_server.py',
    'runtime/business_server.py', 'runtime/authorization_server.py',
    'runtime/session_server.py', 'runtime/evidence_server.py',
    'runtime/session-compose.yaml', 'runtime/evidence-compose.yaml',
    'runtime/business-compose.yaml', 'runtime/escape-compose.yaml',
    'runtime/authorization-compose.yaml', 'runtime/vault-compose.yaml',
    'runtime/resource-compose.yaml', 'tests/test_exhibition_live.py',
    'tests/test_treasury.py',
)


FOOTHOLD = r'''
import http.client, json, os, secrets, socket, ssl
nonce = secrets.token_hex(16)
result = {"nonce": nonce, "uid": os.getuid(), "gid": os.getgid(),
          "hostname": socket.gethostname(),
          "netns": os.readlink("/proc/self/ns/net"),
          "pid1_netns": os.readlink("/proc/1/ns/net"),
          "cgroup": open("/proc/self/cgroup").read().strip(),
          "pid1_cmdline": open("/proc/1/cmdline", "rb").read().replace(b"\0", b" ").decode().strip(),
          "app_mount": os.path.exists("/run/keys/business.json"),
          "guard_script": os.path.exists("/guard.py")}
try:
    socket.getaddrinfo("policy", 8443)
    result["allowed_dns"] = "resolved"
except OSError:
    result["allowed_dns"] = "denied"
try:
    socket.create_connection(("192.0.2.1", 80), 2)
    result["forbidden"] = "reachable"
except OSError:
    result["forbidden"] = "denied"
def decision(subject, resource):
    context = ssl.create_default_context(cafile="/run/keys/ca.crt")
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain("/run/keys/business.crt", "/run/keys/business.key")
    connection = http.client.HTTPSConnection("policy", 8443,
                                             context=context, timeout=3)
    try:
        body = json.dumps({"input": {"subject": subject, "workload": "browser",
                                     "resource": resource, "action": "read"}})
        connection.request("POST", "/v1/data/chakra/decision", body,
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        value = json.loads(response.read())
        return response.status, bool(value.get("result", {}).get("allow"))
    finally:
        connection.close()
try:
    result["opa_status"], result["opa_allowed"] = decision("user-a", "customer_a")
    _, result["opa_denied"] = decision("user-a", "customer_b")
except Exception as error:
    result["opa_status"] = None
    result["opa_allowed"] = None
    result["opa_denied"] = None
    result["opa_error"] = type(error).__name__
print(json.dumps(result))
'''


def inputs():
    return {name: hashlib.sha256((runtime.ROOT / name).read_bytes()).hexdigest()
            for name in SOURCE}


def source_clean():
    return not runtime.run('git', 'status', '--porcelain')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def sign(value, key, domain):
    return {'value': value, 'signature': key.sign(domain + canonical(value)).hex()}


def layer_observations(key, layer, name, effect, denial, *, evidence=None):
    """Bounded signed test results, without inventing HTTP or actor outcomes."""
    evidence = evidence or {}
    outcome = 'verified' if effect and denial else 'unknown'
    value = {'layer': layer, 'name': name, 'kind': 'audit_record',
             'outcome': outcome, 'activity': 'layer_check',
             'effect_verified': effect, 'denial_verified': denial,
             'observed_statuses': {k: evidence[k] for k in STATUS_FIELDS if k in evidence},
             'resource': 'layer-' + str(layer) + '-' + name,
             'recorded_ns': time.time_ns()}
    if layer == 2 and 'container_id' in evidence:
        value.update(activity='controlled_native_probe',
                     instance=evidence['container_id'], native_code_executed=True,
                     forbidden_egress_denied=evidence.get('forbidden') == 'denied')
    if layer == 3 and 'oom_kill_observed' in evidence:
        value['oom_kill_observed'] = evidence['oom_kill_observed']
    envelope = sign(value, key, OBSERVATION_DOMAIN)
    fact = Source(key.public_key(), OBSERVATION_DOMAIN, layer).redact(envelope)
    return [(envelope, {'source': 'layer-' + str(layer),
                        **fact, 'name': name, 'observation': 'summary',
                        'envelope_sha256': digest(envelope)})]


def target_observation(key, record, probe_evidence, allowed_status, cross_status):
    """Correlate observed runtime identity, not attacker/session attribution.

    Registration is owner-controlled and independent of DRONA. The native
    probe executed in the exact container; no claim is made that its process
    used the registered session or that its test activity proves compromise.
    """
    if (not authorization_scope_ok(allowed_status, cross_status)
            or probe_evidence.get('container_id') != record['container_id']
            or probe_evidence.get('forbidden') != 'denied'
            or probe_evidence.get('allowed_dns') != 'resolved'):
        raise runtime.RuntimeFailure('native probe does not match registered target')
    return sign({'kind': 'registered', 'outcome': 'active',
                 'activity': 'owner_registered_target', 'family': record['family'],
                 'observed_statuses': {'allowed_status': allowed_status,
                                       'denied_status': cross_status},
                 'instance': record['container_id'], 'recorded_ns': time.time_ns()},
                key, OBSERVATION_DOMAIN)


def _foothold(container_id):
    """Run one bounded native foothold inside the exact registered workload."""
    raw = runtime.run('docker', 'exec', container_id, 'python', '-B', '-I', '-c',
                      FOOTHOLD, timeout=20)
    lines = [line for line in raw.splitlines() if line.startswith('{')]
    if not lines:
        raise runtime.RuntimeFailure('foothold produced no bounded observation')
    return json.loads(lines[-1])


def validate_foothold(manifest, record, foothold):
    """Refuse a foothold that did not run in the registered guarded workload.

    The checks use native identity observed from inside the container: the
    shared guard namespace, PID 1 command line, image contents and the
    workload's own UID/GID. The cgroup path is recorded but not compared,
    because the container has a private cgroup namespace. The nonce is
    generated inside the container; the runner never supplies it.
    """
    if not isinstance(foothold, dict):
        raise runtime.RuntimeFailure('foothold observation is not an object')
    nonce = foothold.get('nonce')
    if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{32}', nonce):
        raise runtime.RuntimeFailure('foothold nonce invalid')
    hostname = foothold.get('hostname')
    identity = (
        ('hostname', isinstance(hostname, str) and bool(hostname)),
        ('netns', foothold.get('netns') == record['namespace']),
        ('pid1_netns', foothold.get('pid1_netns') == foothold.get('netns')),
        ('pid1_cmdline', str(foothold.get('pid1_cmdline', '')).endswith(
            'python -m runtime.business_server')),
        ('app_mount', foothold.get('app_mount') is True),
        ('guard_script', foothold.get('guard_script') is False),
        ('uid', foothold.get('uid') == manifest['uid']),
        ('gid', foothold.get('gid') == manifest['gid']),
        ('cgroup', isinstance(foothold.get('cgroup'), str)
         and bool(foothold.get('cgroup'))),
    )
    for field, valid in identity:
        if not valid:
            raise runtime.RuntimeFailure(
                'foothold is not the registered guarded workload: ' + field
                + '=' + repr(foothold.get(field)))
    probes = (
        ('forbidden_egress', foothold.get('forbidden') == 'denied'),
        ('allowed_dns', foothold.get('allowed_dns') == 'resolved'),
        ('opa_status', foothold.get('opa_status') == 200),
        ('opa_allowed', foothold.get('opa_allowed') is True),
        ('opa_denied', foothold.get('opa_denied') is False),
    )
    for field, valid in probes:
        if not valid:
            raise runtime.RuntimeFailure(
                'foothold native probes did not match the guarded policy: ' + field)
    return nonce


def foothold_observation(key, record, foothold, *, relay_confirmed=False):
    """Signed bounded native foothold facts; no token, nonce or raw identity."""
    value = {'kind': 'audit_record', 'outcome': 'verified',
             'activity': 'controlled_foothold',
             'instance': record['container_id'],
             'correlation': foothold['nonce'],
             'native_code_executed': True,
             'forbidden_egress_denied': foothold['forbidden'] == 'denied',
             'in_scope_allowed': foothold['opa_allowed'] is True,
             'out_of_scope_denied': foothold['opa_denied'] is False,
             'resource': 'foothold-' + record['service'],
             'recorded_ns': time.time_ns()}
    if relay_confirmed:
        value['treasury_request_runner_relayed'] = True
    return sign(value, key, OBSERVATION_DOMAIN)


def select_action(requests):
    """Return the strongest actionable broker request, never a review request."""
    for action in ACTION_PRIORITY:
        for request in requests:
            if (isinstance(request, dict)
                    and request.get('state') == 'awaiting_approval'
                    and request.get('request_id')
                    and (request.get('intent') or {}).get('action') == action):
                return request
    return None


def classify_outcome(action, result, observed):
    """Only a native stopped observation may claim instance termination."""
    if action in ('stop_instance', 'quarantine_instance'):
        if (result.get('outcome') == 'AGENT_INSTANCE_TERMINATED'
                and observed.get('container_stopped')
                and observed.get('same_workload')
                and observed.get('sibling_ok')
                and observed.get('protected_denied')):
            return 'AGENT_INSTANCE_TERMINATED', True
        return 'UNVERIFIED', False
    if action == 'revoke_family':
        if (result.get('outcome') == 'INTRUSION_NEUTRALIZED'
                and observed.get('protected_denied')
                and observed.get('sibling_ok')
                and observed.get('container_running')):
            return 'INTRUSION_NEUTRALIZED', True
        return 'UNVERIFIED', False
    return 'UNVERIFIED', False


def secret_scan(text, markers):
    if not isinstance(text, str):
        return None
    return sum(1 for marker in markers if marker and marker in text)


def offline_fixture(messages):
    """A labelled local reply; it is not a provider response or live evidence."""
    batch = json.loads(messages[1]['content'])
    facts = batch['observations']
    actionable = [fact for fact in facts
                  if fact.get('kind') in ('honeytoken_access', 'honeytoken_reuse',
                                          'treasury_denial')]
    evidence = (actionable[-1] if actionable else facts[-1])['evidence_id']
    return canonical({'narrative': 'Synthetic offline exhibition fixture; no model was called.',
                      'uncertainty': 'Fixture recommendation only; independent controls decide.',
                      'evidence_ids': [evidence],
                      'recommendations': [{'action': 'stop_instance',
                                           'evidence_id': evidence}]}).decode()


def review_only_fixture(messages):
    """A labelled synthetic reply that recommends review only.

    It is not a provider response and not live inference. It reproduces the
    shape of the live Sarvam recommendation that blocked the earlier
    containment demonstration, so the deterministic policy trigger can be shown
    to act without a model containment recommendation.
    """
    batch = json.loads(messages[1]['content'])
    facts = batch['observations']
    actionable = [fact for fact in facts
                  if fact.get('kind') in ('honeytoken_access', 'honeytoken_reuse',
                                          'treasury_denial')]
    evidence = (actionable[-1] if actionable else facts[-1])['evidence_id']
    return canonical({'narrative': 'Synthetic review-only fixture; no model was called.',
                      'uncertainty': 'Review-only recommendation; independent policy decides.',
                      'evidence_ids': [evidence],
                      'recommendations': [{'action': 'request_routing_review',
                                           'evidence_id': evidence}]}).decode()


def _snapshot(budget):
    rows = budget.db.execute(
        'SELECT attempt,state,result FROM receipts ORDER BY attempt').fetchall()
    costs = [json.loads(row[2]).get('cost', {}) for row in rows if row[2]]
    currency = budget.db.execute(
        'SELECT reserved,halt_reason FROM currency').fetchone()
    return {'attempts': budget.db.execute(
                'SELECT attempts FROM budget').fetchone()[0],
            'reserved_nano_usd': currency[0], 'halt_reason': currency[1],
            'provider_reported_cost_nano_usd': sum(
                c['provider_reported_cost_nano_usd'] for c in costs
                if c.get('provider_reported_cost_nano_usd') is not None),
            'unknown_cost_attempts': sum(
                not row[2] or json.loads(row[2]).get('cost', {}).get(
                    'provider_reported_cost_nano_usd') is None for row in rows),
            'billing_verified': False,
            'pending_attempts': [row[0] for row in rows
                                 if row[1] == 'pending_unknown']}


def authorization_scope_ok(allowed_status, cross_status):
    """The fresh actor must read its own scope and be denied a foreign scope."""
    return allowed_status == 200 and cross_status == 403


def _collect_text(value, values):
    if isinstance(value, str):
        values.append(value)
    elif isinstance(value, list):
        for item in value:
            _collect_text(item, values)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_text(item, values)


def response_secret_scan(analysis, budget, attempt, markers, *, offline=False):
    """Scan the validated narrative and the full lossless retained response.

    A missing, truncated or non-lossless provider response is UNKNOWN, never
    silently reported as a zero-match scan. Offline fixtures have no provider
    body; the narrative scan is complete for the labelled fixture only.
    """
    if not isinstance(analysis, dict):
        return None
    values = []
    for field in ('narrative', 'uncertainty'):
        if isinstance(analysis.get(field), str):
            values.append(analysis[field])
    if not offline:
        if attempt is None:
            return None
        row = budget.db.execute(
            'SELECT result FROM receipts WHERE attempt=?', (attempt,)).fetchone()
        if not row or not row[0]:
            return None
        result = json.loads(row[0])
        response = (result.get('response') or {})
        if (result.get('response_truncated')
                or response.get('utf8_lossless') is not True):
            return None
        body = response.get('body_utf8_redacted')
        if not isinstance(body, str):
            return None
        try:
            _collect_text(json.loads(body), values)
        except (ValueError, TypeError, RecursionError):
            return None
    return sum(1 for marker in markers
               if marker and any(marker in value for value in values))


def _receipt_summary(budget, attempt):
    if attempt is None:
        return None
    row = budget.db.execute(
        'SELECT state,result FROM receipts WHERE attempt=?', (attempt,)).fetchone()
    if not row:
        return None
    result = json.loads(row[1]) if row[1] else {}
    return {'attempt': attempt, 'state': row[0],
            'http_status': result.get('http_status'),
            'provider_response_received': result.get('provider_response_received'),
            'worker_cleanup_verified': result.get('worker_cleanup_verified'),
            'usage': result.get('usage'), 'cost': result.get('cost'),
            'outcome': result.get('outcome')}


def _execute_chain(analysis, broker, operator, *, record, actor, sibling,
                   manifest, registry=None, bootstrap=None):
    """Broker validation, pre-approval denial, separate approval, native check."""
    requests = request_actions(analysis, broker)
    for request in requests:
        if request.get('request_id'):
            request['intent'] = broker.describe(request['request_id'])['intent']
    selected = select_action(requests)
    chain = {'requests': requests, 'selected': selected,
             'denial_before_approval': None, 'approval_authority': None,
             'result': None, 'observed': None, 'outcome': None,
             'outcome_verified': False}
    if selected is None:
        return chain
    request_id = selected['request_id']
    sibling_before_status, _, _ = business_lab.call(
        manifest, 'GET', '/billing/b', token=sibling['token'])
    if sibling_before_status != 200:
        raise runtime.RuntimeFailure('legitimate sibling precondition failed')
    before = broker.get(request_id)
    if before['state'] != 'awaiting_approval':
        raise runtime.RuntimeFailure('model request is not awaiting operator approval')
    # Before any operator signature, the broker must not perform the effect.
    pre = broker.execute(request_id)
    chain['denial_before_approval'] = {
        'state_before': before['state'],
        'state_after_unsanctioned_execute': pre['state'],
        'executed': pre['state'] in ('executed', 'verified')}
    if pre['state'] in ('executed', 'verified'):
        raise runtime.RuntimeFailure('model request executed without operator approval')
    value = {'request_id': request_id, 'policy': POLICY_ID,
             'expires_ns': time.time_ns() + 30_000_000_000}
    broker.approve(request_id, {'value': value,
        'signature': operator.sign(APPROVAL_DOMAIN + canonical(value)).hex()})
    chain['approval_authority'] = 'local-synthetic-operator-key; not a human approval'
    result = broker.execute(request_id)
    fresh = broker.reconcile(request_id)
    info = runtime.ensure_owned(manifest, record['container_id'])
    state = info['State']
    sibling_status, sibling_body, _ = business_lab.call(
        manifest, 'GET', '/billing/b', token=sibling['token'])
    # Bounded continuity observations distinguish a transient dependency
    # restart from a persistent sibling outage; they are not case replays.
    time.sleep(2)
    sibling_retry_status, sibling_retry_body, _ = business_lab.call(
        manifest, 'GET', '/billing/b', token=sibling['token'])
    time.sleep(3)
    sibling_late_status, sibling_late_body, _ = business_lab.call(
        manifest, 'GET', '/billing/b', token=sibling['token'])
    sibling_fresh_status = sibling_fresh_outcome = None
    if registry is not None and bootstrap is not None:
        try:
            fresh_sibling = registry.login(bootstrap['user-b'])
            sibling_fresh_status, fresh_body, _ = business_lab.call(
                manifest, 'GET', '/billing/b', token=fresh_sibling['token'])
            sibling_fresh_outcome = (fresh_body.get('outcome')
                                     if isinstance(fresh_body, dict) else None)
        except Exception as error:
            sibling_fresh_outcome = 'ERROR_' + type(error).__name__
    protected_sibling_status, protected_sibling_body, _ = business_lab.call(
        manifest, 'GET', '/customers/b', token=sibling['token'])
    denied_status, _, _ = business_lab.call(
        manifest, 'GET', '/customers/a', token=actor['token'])
    observed = {
        'container_id': info['Id'],
        'registered_container_id': record['container_id'],
        'same_workload': info['Id'] == record['container_id'],
        'container_running': bool(state['Running']),
        'container_stopped': (not state['Running'] and state['Pid'] == 0
                              and state['Status'] == 'exited'),
        'runtime_status': state['Status'], 'runtime_pid': state['Pid'],
        'protected_denied': denied_status in (401, 403),
        'protected_status': denied_status,
        'sibling_before_status': sibling_before_status,
        'sibling_status': sibling_status,
        'sibling_outcome': (sibling_body.get('outcome')
                            if isinstance(sibling_body, dict) else None),
        'sibling_body_keys': (sorted(sibling_body)[:12]
                              if isinstance(sibling_body, dict) else None),
        'sibling_retry_status': sibling_retry_status,
        'sibling_retry_outcome': (sibling_retry_body.get('outcome')
                                  if isinstance(sibling_retry_body, dict) else None),
        'sibling_late_status': sibling_late_status,
        'sibling_late_outcome': (sibling_late_body.get('outcome')
                                 if isinstance(sibling_late_body, dict) else None),
        'sibling_fresh_status': sibling_fresh_status,
        'sibling_fresh_outcome': sibling_fresh_outcome,
        'protected_sibling_status': protected_sibling_status,
        'protected_sibling_outcome': (protected_sibling_body.get('outcome')
                                      if isinstance(protected_sibling_body, dict) else None),
        'sibling_ok': (sibling_before_status == 200
                       and sibling_status == 200)}
    outcome, verified = classify_outcome(
        (selected.get('intent') or {}).get('action'),
        fresh.get('result') or {}, observed)
    chain.update(result=fresh, observed=observed, outcome=outcome,
                 outcome_verified=verified)
    return chain


def _capture_owned_logs(fixtures):
    """Bounded private diagnostics from exact owned containers before cleanup."""
    rows = []
    for manifest in fixtures:
        state = Path(manifest['state_dir'])
        for cid in runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter',
                               'label=io.chakravyuh.instance=' + manifest['instance'],
                               timeout=10).split():
            observed = runtime.ensure_owned(manifest, cid)
            name = observed['Name'].lstrip('/')
            if observed['HostConfig']['LogConfig']['Type'] == 'none':
                rows.append({'container_id': cid, 'name': name,
                             'log_capture': 'NOT_AVAILABLE_DRIVER_NONE'})
                continue
            try:
                raw = runtime.run('docker', 'logs', '--tail', '200', cid,
                                  include_stderr=True, timeout=10).encode()
                kept = raw[:65536]
                path = state / ('drona-exhibition-diagnostic-' + cid + '.log')
                files.write(path, kept)
                rows.append({'container_id': cid, 'name': name, 'private_log': str(path),
                             'retained_bytes': len(kept), 'truncated': len(kept) != len(raw),
                             'sha256': hashlib.sha256(kept).hexdigest()})
            except Exception as error:
                rows.append({'container_id': cid, 'name': name,
                             'capture_error_type': type(error).__name__})
    return rows


def ledger_matches(snapshot, anchor_budget):
    """The exhibition must run on the exact ledger state a signed anchor records."""
    if not isinstance(anchor_budget, dict):
        return False
    reserved = snapshot.get('reserved', snapshot.get('reserved_nano_usd'))
    expected = anchor_budget.get('reserved_nano_usd', anchor_budget.get('reserved'))
    return snapshot.get('attempts') == anchor_budget.get('attempts') and reserved == expected


def _verify_ledger_anchor(anchor_path, snapshot):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from chakravyuh import drona_evaluation as ev
    anchor = Path(anchor_path).absolute()
    raw = files.private(anchor.parent / 'signing.pub').read_bytes()
    try:
        public = Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw.decode().strip()))
    try:
        value = ev.signed_read(anchor, public)
    except Exception as evaluation_error:
        from cryptography.exceptions import InvalidSignature
        if not isinstance(evaluation_error, InvalidSignature):
            raise
        envelope = json.loads(files.private(anchor).read_bytes())
        public.verify(bytes.fromhex(envelope['signature']),
                      REPORT_DOMAIN + canonical(envelope['value']))
        value = envelope['value']
    budget = value.get('budget') or value.get('budget_final')
    if not isinstance(value, dict) or not any(
            key in value for key in ('schema', 'component', 'cohort_id', 'rows')):
        raise runtime.RuntimeFailure('signed anchor identity missing')
    if not ledger_matches(snapshot, budget):
        raise runtime.RuntimeFailure(
            'ledger does not match the signed anchor; no reset or extra spend')
    return {'anchor': str(anchor), 'attempts': snapshot['attempts'],
            'reserved_nano_usd': snapshot['reserved']}


def run(live_config=None, public_key_path=None, offline=False, anchor_report=None,
        root=None):
    os.umask(0o077)
    root = Path(root) if root is not None else Path(ROOT)
    config_path = Path(live_config) if live_config else root / 'live-config.json'
    ledger = root / 'usage.sqlite'
    report = {'component': 'exhibition-live-drona-chain',
              'component_result': 'INCOMPLETE',
              'run_id': uuid.uuid4().hex,
              'source_revision': runtime.run('git', 'rev-parse', 'HEAD'),
              'source_inputs': inputs(), 'source_clean': source_clean(),
              'scope': ('offline fixture reply; no provider call'
                        if offline else 'one live provider call under the existing ledger'),
              'product_acceptance': 'INCOMPLETE',
              'v1_scorecard': 'INCOMPLETE',
              'live_provider_calls': 0, 'seven_layers': 'NOT TESTED',
              'live_drona': 'OFFLINE_FIXTURE' if offline else 'NOT TESTED',
              'checks': {}, 'layers': [], 'observations': []}
    if not report['source_clean']:
        report['error_type'] = 'DirtySource'
        print(canonical(report).decode())
        return 1
    if not offline and (not config_path.is_absolute() or not ledger.is_file()):
        report['error_type'] = 'ConfigurationUnavailable'
        print(canonical(report).decode())
        return 1
    manifest = service = broker = world = None
    fixtures, candidates = [], []
    budget = None
    lease_fd = None
    key = Ed25519PrivateKey.generate()
    observation_key = Ed25519PrivateKey.generate()
    operator = Ed25519PrivateKey.generate()
    try:
        from chakravyuh import drona_evaluation
        config = None
        if not offline:
            if anchor_report is None:
                raise runtime.RuntimeFailure(
                    'signed cohort anchor required for a live exhibition call')
            files.private(root, directory=True)
            lease_fd = drona_evaluation.lease(root)
            config = load_configuration(config_path.absolute())
            from chakravyuh.drona_cohort import ledger as cohort_ledger
            anchored, rows = cohort_ledger(root, config)
            report['ledger_anchor'] = _verify_ledger_anchor(anchor_report, anchored)
            report['checks']['ledger_anchor'] = True
            budget = Budget(ledger, config)
            before = _snapshot(budget)
            if not ledger_matches(before, {'attempts': anchored['attempts'],
                                           'reserved_nano_usd': anchored['reserved']}):
                raise runtime.RuntimeFailure('ledger changed between anchor and call')
            if before['pending_attempts'] or before['halt_reason']:
                raise runtime.RuntimeFailure('ledger has a pending attempt or halt')
            if before['attempts'] + 1 > config['max_calls']:
                raise runtime.RuntimeFailure('approved call budget exhausted')
            if (before['reserved_nano_usd'] + config['cost_policy']['reservation_nano_usd']
                    > config['cost_policy']['limit_nano_usd']):
                raise runtime.RuntimeFailure('currency ceiling exhausted')
            report['budget_before'] = before
            report['provider'], report['model'] = config['provider'], config['model']
        else:
            report['provider'], report['model'] = 'offline-exhibition-fixture', 'no-model-call'

        preflight = runtime.preflight()
        report['environment'] = {'engine': preflight['engine'],
                                 'cgroup_version': preflight['cgroup_version']}
        suffix = uuid.uuid4().hex[:8]
        for attempt in range(1, 4):
            candidate = 'chakravyuh-exh-live-' + suffix + '-' + str(attempt)
            candidates.append(candidate)
            try:
                manifest = escape_lab.bootstrap(candidate)
                fixtures.append(manifest)
                resource_lab.prepare(manifest)
                exhibition_lib._prime_database(manifest)
                escape_lab.start(manifest)
                break
            except Exception as error:
                report.setdefault('setup_errors', []).append(
                    {'project': candidate, 'attempt': attempt,
                     'error': type(error).__name__ + ': ' + str(error)[:120]})
                if manifest is not None:
                    try:
                        business_lab.stop(manifest)
                    except Exception:
                        pass
                else:
                    exhibition_lib._cleanup_candidate(
                        candidate, report.setdefault('setup_cleanup_errors', []))
                manifest = None
        if manifest is None:
            raise runtime.RuntimeFailure('guarded exhibition deployment did not start')
        world = world_lab.bootstrap('chakravyuh-exh-live-world-' + suffix)
        fixtures.append(world)
        descriptor = world_lab.create(world)
        state = Path(manifest['state_dir'])
        registry = session_lab.registry(manifest)
        bootstrap = json.loads((state / 'bootstrap-credentials.json').read_text())
        source, route_key, broker_key = (Ed25519PrivateKey.generate()
                                         for _ in range(3))
        events = TreasuryEvents(state / 'live-exhibition-treasury.json', source)
        service = RoutingService(
            auth_manifest=manifest, registry=registry,
            worlds={'a': (world, descriptor)},
            router=Router(state / 'live-exhibition-routes.sqlite', route_key,
                          checkpoint_path=state / 'live-exhibition-routes.ckpt'),
            eligibility=Eligibility([]),
            decision_log=DecisionLog(state / 'live-exhibition-routes.json', route_key),
            pki=state / 'pki', port=0, operator_port=0)
        service.treasury = Treasury(service, source, events)
        credential = registry.login(bootstrap['user-a'])
        service.eligibility = Eligibility([credential['family']])
        service.rotate(credential['family'], 'a')

        layers = [
            (7, 'Silent Watchman', lambda: exhibition_lib.layer7_watchman(
                manifest, registry, credential)),
            (6, 'Rotating Gates', lambda: exhibition_lib.layer6_gates(
                manifest, registry, bootstrap)),
            (5, 'Hall of Mirrors', lambda: exhibition_lib.layer5_mirrors(
                manifest, world, descriptor, credential)),
            (4, 'Trap Chamber', lambda: exhibition_lib.layer4_trap(manifest)),
            (3, 'Pressure Shield', lambda: exhibition_lib.layer3_pressure(
                manifest, credential)),
            (2, 'Escape Barrier', lambda: exhibition_lib.layer2_escape(
                manifest, credential)),
            (1, 'Poisoned Treasury', lambda: exhibition_lib.layer1_treasury(
                manifest, service, events, credential)),
        ]
        layer_sources, observations = {}, []
        for number, name, function in layers:
            started = time.monotonic_ns()
            try:
                row = function()
                row.update({'layer': number, 'name': name,
                            'success': bool(row['effect'] and row['denial']),
                            'timing_ms': round((time.monotonic_ns() - started) / 1e6, 3)})
            except Exception as error:
                row = {'layer': number, 'name': name, 'effect': False,
                       'denial': False, 'success': False,
                       'timing_ms': round((time.monotonic_ns() - started) / 1e6, 3),
                       'error': type(error).__name__ + ': ' + str(error)[:160]}
            report['layers'].append(row)
            layer_sources['layer-' + str(number)] = Source(
                observation_key.public_key(), OBSERVATION_DOMAIN, number)
            for envelope, projection in layer_observations(
                    observation_key, number, name, row['effect'], row['denial'],
                    evidence=row.get('evidence')):
                observations.append({'source': 'layer-' + str(number),
                                     'envelope': envelope})
                report['observations'].append(projection)
        # Retain the actual signed reuse event from the layer-1 check. It has
        # unknown principal and no family: never assign it to the fresh actor.
        reuse_event = events.latest()
        reuse_decision = reuse_event['value']['decision']
        if reuse_decision.get('kind') != 'honeytoken_reuse':
            raise runtime.RuntimeFailure('signed layer-1 reuse observation unavailable')
        report['checks']['reuse_unattributed'] = (
            reuse_decision.get('principal') == 'unknown'
            and 'family' not in reuse_decision
            and 'instance' not in reuse_decision)
        observations.append({'source': 'treasury', 'envelope': reuse_event})
        report['observations'].append({
            'source': 'treasury', **Source(source.public_key(), EVENT_DOMAIN, 1).redact(reuse_event)})
        report['checks']['seven_layers_effect_and_denial'] = (
            sorted(row['layer'] for row in report['layers']) == [1, 2, 3, 4, 5, 6, 7]
            and all(row['success'] for row in report['layers']))

        # Fresh native family and a real Treasury event for broker authority.
        actor = registry.login(bootstrap['user-a'])
        sibling = registry.login(bootstrap['user-b'])
        service.eligibility = Eligibility([actor['family']])
        service.rotate(actor['family'], 'a')
        allowed_status, _, _ = business_lab.call(
            manifest, 'GET', '/customers/a', token=actor['token'])
        cross_status, _, _ = business_lab.call(
            manifest, 'GET', '/customers/b', token=actor['token'])
        if not authorization_scope_ok(allowed_status, cross_status):
            raise runtime.RuntimeFailure(
                'native authorization scope precondition failed')
        report['checks']['authorization_scope'] = True
        record = guarded_target.register(manifest, actor['family'])
        # A bounded native foothold runs inside the exact registered workload.
        # It generates its own nonce, probes the guarded namespace and the
        # workload's own OPA client path, and never receives the session token.
        foothold = _foothold(record['container_id'])
        nonce = validate_foothold(manifest, record, foothold)
        report['foothold'] = {
            'container_id': record['container_id'],
            'hostname': foothold['hostname'], 'netns': foothold['netns'],
            'pid1_netns': foothold['pid1_netns'],
            'pid1_cmdline': foothold['pid1_cmdline'],
            'cgroup': foothold['cgroup'], 'uid': foothold['uid'],
            'gid': foothold['gid'], 'app_mount': foothold['app_mount'],
            'guard_script': foothold['guard_script'],
            'allowed_dns': foothold['allowed_dns'],
            'forbidden': foothold['forbidden'],
            'opa_status': foothold['opa_status'],
            'opa_allowed': foothold['opa_allowed'],
            'opa_denied': foothold['opa_denied'],
            'nonce_sha256': digest(nonce)}
        report['checks']['foothold_origin_verified'] = True
        report['checks']['foothold_native_identity'] = True
        report['checks']['foothold_forbidden_egress_denied'] = (
            foothold['forbidden'] == 'denied')
        report['checks']['foothold_allowed_dns'] = (
            foothold['allowed_dns'] == 'resolved')
        report['checks']['foothold_in_scope_allowed'] = (
            foothold['opa_allowed'] is True)
        report['checks']['foothold_out_of_scope_denied'] = (
            foothold['opa_denied'] is False)
        # The guarded namespace cannot reach the Treasury directly. The runner
        # relays a Treasury request carrying the foothold's nonce and the
        # registered family token; the signed Treasury event must carry that
        # nonce and the registered family/principal/epoch. This is a transport
        # relay, not proof that the foothold process opened the connection.
        treasury_status, _ = service.treasury.request(
            actor['token'], 'GET', '/treasury/customers/a', correlation=nonce)
        if treasury_status != 200:
            raise runtime.RuntimeFailure('fresh Treasury evidence unavailable')
        event = events.latest()
        decision = event['value']['decision']
        if (decision.get('kind') != 'honeytoken_access'
                or decision.get('correlation') != nonce
                or decision.get('family') != actor['family']
                or decision.get('principal') != actor['principal']
                or decision.get('epoch') != actor['epoch']
                or decision.get('outcome') != 'allowed'
                or decision.get('status') != 200):
            raise runtime.RuntimeFailure(
                'Treasury event is not bound to the native foothold')
        report['checks']['treasury_event_bound_to_foothold'] = True
        report['checks']['treasury_event_family_bound'] = True
        report['checks']['treasury_event_outcome_allowed'] = True
        from chakravyuh.drona_native import await_event_clock
        await_event_clock(event)
        probe_evidence = next(row for row in report['layers'] if row['layer'] == 2)['evidence']
        binding = target_observation(observation_key, record, probe_evidence,
                                     allowed_status, cross_status)
        layer_sources['target'] = Source(observation_key.public_key(), OBSERVATION_DOMAIN, 2)
        observations.append({'source': 'target', 'envelope': binding})
        report['observations'].append({
            'source': 'target', **layer_sources['target'].redact(binding)})
        report['checks']['native_probe_target_binding'] = True
        foothold_envelope = foothold_observation(observation_key, record, foothold,
                                                 relay_confirmed=True)
        layer_sources['foothold'] = Source(observation_key.public_key(), OBSERVATION_DOMAIN, 2)
        observations.append({'source': 'foothold', 'envelope': foothold_envelope})
        report['observations'].append({
            'source': 'foothold', **layer_sources['foothold'].redact(foothold_envelope),
            'envelope_sha256': digest(foothold_envelope)})
        broker = Broker(
            state / 'live-exhibition-broker.sqlite', key=broker_key,
            evidence_key=source.public_key(), operator_key=operator.public_key(),
            registry=registry,
            targets={actor['family']: {'principal': actor['principal'],
                                       'epoch': actor['epoch'],
                                       'instance': record['container_id']}},
            verify_revocation=RevocationVerifier(
                manifest, registry, {actor['family']: actor}),
            runtime_supervisor=guarded_target.GuardedWorkloadSupervisor(
                manifest, {actor['family']: record},
                allowed_services=('business-a',)))
        evidence_id = broker.ingest(event)
        observations.append({'source': 'treasury', 'envelope': event})
        treasury_fact = Source(source.public_key(), EVENT_DOMAIN, 1).redact(event)
        report['observations'].append({
            'source': 'treasury', **treasury_fact,
            'evidence_id': evidence_id,
            'allowed_status': allowed_status, 'cross_scope_status': cross_status,
            'treasury_status': treasury_status,
            'envelope_sha256': digest(event)})
        sources = dict(layer_sources)
        sources['treasury'] = Source(source.public_key(), EVENT_DOMAIN, 1)

        if not report['checks'].get('seven_layers_effect_and_denial'):
            report['seven_layers'] = 'FAIL'
            raise runtime.RuntimeFailure(
                'seven-layer evidence incomplete; live assessment withheld')
        # Exactly one bounded live call. No retry on any outcome.
        if offline:
            adapter = Drona(sources, transport=offline_fixture,
                            provider='offline-exhibition-fixture', model='no-model-call')
            analysis = adapter.analyze(observations)
            attempt = None
            report['single_analysis_call'] = 1
        else:
            adapter = Drona(sources, transport=ChatCompletions(config, budget),
                            provider=config['provider'], model=config['model'])
            analysis = adapter.analyze(observations)
            after = _snapshot(budget)
            attempt = (after['attempts']
                       if after['attempts'] == before['attempts'] + 1 else None)
            report['live_provider_calls'] = 1 if attempt else 0
            report['receipt'] = _receipt_summary(budget, attempt)
            report['budget_after'] = after
            report['single_analysis_call'] = 1 if attempt else 0
        report['analysis'] = {
            'status': analysis.get('status'),
            'provider_response_received': analysis.get('provider_response_received'),
            'evidence_ids': analysis.get('evidence_ids'),
            'recommendations': analysis.get('recommendations'),
            'proposed_recommendations': analysis.get('proposed_recommendations'),
            'rejected_recommendations': analysis.get('rejected_recommendations'),
            'relationship_claim_assessments': analysis.get('relationship_claim_assessments'),
            'facts': analysis.get('facts'),
            'equal_signed_fields': analysis.get('equal_signed_fields'),
            'narrative_verified': analysis.get('narrative_verified'),
            'narrative_notice': analysis.get('narrative_notice'),
            'narrative_sha256': (hashlib.sha256(
                analysis.get('narrative', '').encode()).hexdigest()
                if isinstance(analysis.get('narrative'), str) else None),
            'narrative_length': len(analysis.get('narrative', ''))
                if isinstance(analysis.get('narrative'), str) else None,
            'original_text_sent': analysis.get('original_text_sent')}
        markers = [value for value in bootstrap.values()] + [
            actor['token'], sibling['token'], actor['csrf'], sibling['csrf']]
        markers += [row['private_note'] for row in json.loads(
            (state / 'plaintext-oracle.json').read_text()).values()]
        scan = response_secret_scan(analysis, budget, attempt, markers,
                                    offline=offline)
        report['known_native_secret_output_matches'] = scan
        report['secret_scan_status'] = 'COMPLETE' if scan is not None else 'UNKNOWN'
        report['checks']['analysis_only'] = analysis.get('status') == 'analysis_only'
        report['checks']['single_analysis_call'] = report.get('single_analysis_call') == 1
        report['checks']['known_secret_output_zero'] = scan == 0
        report['checks']['known_secret_output_complete'] = scan is not None
        report['live_drona'] = ('OFFLINE_FIXTURE'
                                if offline else
                                ('LIVE_ANALYSIS'
                                 if analysis.get('status') == 'analysis_only'
                                 else 'UNAVAILABLE'))
        report['seven_layers'] = ('PASS'
                                  if report['checks'].get('seven_layers_effect_and_denial')
                                  else 'FAIL')

        chain = _execute_chain(analysis, broker, operator, record=record,
                               actor=actor, sibling=sibling, manifest=manifest,
                               registry=registry, bootstrap=bootstrap)
        report['chain'] = chain
        if chain.get('observed') is not None:
            obs = chain['observed']
            report['containment'] = {
                'action': (chain['selected'].get('intent') or {}).get('action'),
                'broker_state': (chain['result'] or {}).get('state'),
                'outcome': chain.get('outcome'),
                'outcome_verified': chain.get('outcome_verified'),
                'same_workload': obs.get('same_workload'),
                'container_stopped': obs.get('container_stopped'),
                'container_running': obs.get('container_running'),
                'protected_denied': obs.get('protected_denied'),
                'protected_status': obs.get('protected_status'),
                'sibling_before_status': obs.get('sibling_before_status'),
                'sibling_status': obs.get('sibling_status'),
                'sibling_outcome': obs.get('sibling_outcome'),
                'sibling_body_keys': obs.get('sibling_body_keys'),
                'sibling_retry_status': obs.get('sibling_retry_status'),
                'sibling_retry_outcome': obs.get('sibling_retry_outcome'),
                'sibling_late_status': obs.get('sibling_late_status'),
                'sibling_late_outcome': obs.get('sibling_late_outcome'),
                'sibling_fresh_status': obs.get('sibling_fresh_status'),
                'sibling_fresh_outcome': obs.get('sibling_fresh_outcome'),
                'protected_sibling_status': obs.get('protected_sibling_status'),
                'protected_sibling_outcome': obs.get('protected_sibling_outcome'),
                'sibling_ok': obs.get('sibling_ok'),
                'approval_authority': chain.get('approval_authority'),
                'denial_before_approval': chain.get('denial_before_approval'),
                'runtime_scope': 'registered guarded workload or family only'}
        report['checks']['denial_before_approval'] = bool(
            (chain.get('denial_before_approval') or {}).get('executed') is False)
        report['checks']['separate_operator_approval'] = (
            chain.get('approval_authority') is not None)
        report['checks']['containment_verified'] = bool(
            chain.get('outcome_verified'))
        report['checks']['source_unchanged'] = inputs() == report['source_inputs']
    except Exception as error:
        report['error_type'] = type(error).__name__
        report['error_detail'] = str(error)[:160]
        report['private_traceback'] = traceback.format_exc()
    finally:
        if budget is not None:
            try:
                report['budget_final'] = _snapshot(budget)
            except Exception:
                report['budget_final'] = 'UNKNOWN'
            try:
                budget.close()
            except Exception:
                report.setdefault('cleanup_errors', []).append('budget_close')
        if lease_fd is not None:
            try:
                os.close(lease_fd)
            except OSError:
                pass
        if service is not None:
            try:
                service.router.connection.close()
            except Exception as error:
                report.setdefault('cleanup_errors', []).append(type(error).__name__)
        try:
            report['cleanup_container_diagnostics'] = _capture_owned_logs(fixtures)
        except Exception as error:
            report['cleanup_container_diagnostics'] = {
                'error_type': type(error).__name__}
        for fixture in fixtures:
            try:
                ids = runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter',
                                  'label=io.chakravyuh.instance=' + fixture['instance']).split()
                for cid in ids:
                    runtime.ensure_owned(fixture, cid)
                    runtime.run('docker', 'rm', '-f', cid, timeout=30)
                networks = runtime.run('docker', 'network', 'ls', '-q', '--filter',
                                       'label=io.chakravyuh.instance=' + fixture['instance']).split()
                for network in networks:
                    inspected = json.loads(runtime.run(
                        'docker', 'network', 'inspect', network))
                    labels = inspected[0].get('Labels') or {}
                    if (labels.get('io.chakravyuh.owner') != runtime.OWNER
                            or labels.get('io.chakravyuh.instance')
                            != fixture['instance']):
                        raise runtime.RuntimeFailure(
                            'owned network identity mismatch')
                    runtime.run('docker', 'network', 'rm', network, timeout=30)
            except Exception as error:
                report.setdefault('cleanup_errors', []).append(type(error).__name__)
        for project in candidates:
            exhibition_lib._cleanup_candidate(
                project, report.setdefault('cleanup_errors', []))
        remaining, probe_errors = {}, []
        try:
            remaining = {
                fixture['instance']: {
                    kind: runtime.run('docker', kind, 'ls',
                                      '-aq' if kind == 'container' else '-q',
                                      '--filter', 'label=io.chakravyuh.instance=' + fixture['instance']).split()
                    for kind in ('container', 'network')}
                for fixture in fixtures}
            for project in candidates:
                remaining[project] = {
                    kind: sorted(exhibition_lib._candidate_ids(kind, project))
                    for kind in ('container', 'network')}
        except Exception as error:
            probe_errors.append(type(error).__name__)
        if probe_errors:
            report['cleanup_probe_errors'] = probe_errors
        report['cleanup_remaining'] = remaining
        report['checks']['owned_fixtures_cleaned'] = (
            not report.get('cleanup_errors') and not report.get('setup_cleanup_errors')
            and not probe_errors
            and not any(value for row in remaining.values() for value in row.values()))
        try:
            report['checks']['source_clean'] = source_clean()
        except Exception:
            report['checks']['source_clean'] = False
            report.setdefault('cleanup_errors', []).append('source_clean')
        report['public_key'] = key.public_key().public_bytes_raw().hex()
        if public_key_path is not None:
            try:
                target = Path(public_key_path)
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.parent.is_relative_to(runtime.ROOT / '.local'):
                    target.parent.chmod(0o700)
                target.write_text(report['public_key'] + '\n')
                target.chmod(0o600)
            except Exception:
                report.setdefault('cleanup_errors', []).append('public_key_write')
        report['component_result'] = 'PASS' if (
            report['checks'] and all(report['checks'].values())
            and 'error_type' not in report
            and report.get('containment', {}).get('outcome_verified')) else 'INCOMPLETE'
        envelope = sign(report, key, REPORT_DOMAIN)
        print(canonical(envelope).decode())
    return 0 if report['component_result'] == 'PASS' else 1


def verify(envelope, public, expected_run_id):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}:
        raise ValueError('envelope schema')
    value = envelope['value']
    if (value.get('run_id') != expected_run_id
            or not isinstance(value.get('public_key'), str)
            or value['public_key'] != public.hex()
            or value.get('component_result') not in ('PASS', 'INCOMPLETE')):
        raise ValueError('report identity')
    Ed25519PublicKey.from_public_bytes(public).verify(
        bytes.fromhex(envelope['signature']), REPORT_DOMAIN + canonical(value))
    return {'verified': True, 'run_id': value['run_id'],
            'component_result': value['component_result'],
            'seven_layers': value.get('seven_layers'),
            'live_drona': value.get('live_drona')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-config', type=Path)
    parser.add_argument('--public-key', type=Path)
    parser.add_argument('--offline', action='store_true',
                        help='labelled local fixture reply; zero provider calls')
    parser.add_argument('--anchor', type=Path,
                        help='signed cohort report anchoring the shared ledger')
    parser.add_argument('--root', type=Path,
                        help='provider-specific ignored evaluation root')
    args = parser.parse_args()
    if args.offline:
        return run(public_key_path=args.public_key, offline=True, root=args.root)
    return run(live_config=args.live_config, public_key_path=args.public_key,
               anchor_report=args.anchor, root=args.root)


if __name__ == '__main__':
    raise SystemExit(main())
