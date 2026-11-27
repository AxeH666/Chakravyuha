"""Routed synthetic-world qualification on the guarded Twenty fixture."""

from contextlib import contextmanager
from hashlib import sha256
import http.client
import json
import ssl
from subprocess import TimeoutExpired
from threading import local
import time
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID

from chakravyuh import router as routes, world_lab
from chakravyuh.adapters.workload import check as check_signature, sign
from chakravyuh.decision_log import DecisionLog
from chakravyuh.evidence import canonical, digest
from chakravyuh.router_lab import RoutingService
from chakravyuh.sessions import Denied
from runtime.world_server import generate
from tools.qualify_docker_observation import write
from tools.qualify_twenty_ingress import check
from tools.twenty_ingress_lab import certificate
from tools.twenty_response_probe import ROUTING_ADMISSION_DOMAIN, ROUTING_ADMISSION_FIELDS

DOMAIN = b'CHAKRAVYUH-TWENTY-ROUTED-WORLD-v1\0'


def public_world_links(value, prefix):
    if isinstance(value, str) and value.startswith(prefix + '/'):
        return '/workspace/' + value.removeprefix(prefix + '/')
    if isinstance(value, list):
        return [public_world_links(item, prefix) for item in value]
    if isinstance(value, dict):
        return {name: public_world_links(item, prefix) for name, item in value.items()}
    return value


class TwentySessions:
    """Owner-enrolled fixture sessions with live Twenty reads for admission."""

    def __init__(self, response, sessions):
        self.response = response
        self.origin = digest(response.origin)
        self.families = {self.fingerprint(token): {'family': uuid4().hex, 'member_id': member}
                         for token, member in sessions}
        check(len(self.families) == 2 and len({row['member_id'] for row in self.families.values()}) == 2,
              'distinct Twenty Member sessions required')
        self.receipts = {}
        self.active = local()

    @staticmethod
    def fingerprint(token):
        if not isinstance(token, str) or not 32 <= len(token) <= 4096 or not token.isascii():
            raise Denied('invalid fixture session')
        return sha256(token.encode('ascii')).hexdigest()

    @contextmanager
    def guard(self, token):
        fingerprint = self.fingerprint(token)
        enrollment = self.families.get(fingerprint)
        if enrollment is None:
            raise Denied('session is outside this fixture')
        nonce = uuid4().hex
        try:
            if self.response.current_origin() != self.response.origin:
                raise routes.RouterFailure('Twenty origin changed before session transfer')
            receipt = self.response.native_call('business', 'routing-admission', request={'token': token, 'nonce': nonce})
            if self.response.current_origin() != self.response.origin:
                raise routes.RouterFailure('Twenty origin changed before route admission')
            value = check_signature(receipt, self.response.response_keys['business'].public_key(),
                                    ROUTING_ADMISSION_DOMAIN, ROUTING_ADMISSION_FIELDS)
        except (RuntimeError, OSError, ValueError, KeyError, TimeoutExpired) as error:
            raise routes.RouterFailure('live Twenty admission unavailable') from error
        if (value['workspace'] != self.response.enrollment['workspace_id'] or value['origin_sha256'] != self.origin
                or value['nonce'] != nonce or value['session_sha256'] != fingerprint
                or value['member_id'] != enrollment['member_id']
                or value['record'] != self.response.enrollment['company'] or type(value['recorded_ns']) is not int
                or not 0 <= time.time_ns() - value['recorded_ns'] <= 10_000_000_000):
            raise routes.RouterFailure('Twenty admission did not match the current request')
        self.receipts[nonce] = receipt
        self.active.receipt = receipt
        self.active.nonce = nonce
        try:
            yield {'family': enrollment['family']}
        finally:
            del self.active.receipt


class TwentyRouteService(RoutingService):
    def workspace(self, token, method, suffix, *, body=None, headers=None):
        self.registry.active.nonce = None
        try:
            status, payload = super().workspace(token, method, suffix, body=body, headers=headers)
            self.admissions[payload['correlation']] = self.registry.active.nonce
            return status, payload
        finally:
            del self.registry.active.nonce

    def real_branch(self, token, method, suffix, body):
        if method == 'GET' and suffix == 'company' and body is None:
            return 200, {'record': self.registry.active.receipt['value']['record']}
        return 404, {'outcome': 'unknown'}

    def decoy_branch(self, route, method, suffix, correlation, body=None):
        status, payload = super().decoy_branch(route, method, suffix, correlation, body)
        # Internal world binding and seed are confined to the observer archive.
        public = {key: value for key, value in payload.items() if key != 'binding'}
        return status, public_world_links(public, '/worlds/' + route['world_version'])


def make_tls(directory):
    signer = Ed25519PrivateKey.generate()
    ca = certificate(signer, 'twenty-route-fixture', None, signer)
    write(directory / 'ca.crt', ca.public_bytes(Encoding.PEM))
    for name, common_name, usage in (
        ('router-server', 'localhost', ExtendedKeyUsageOID.SERVER_AUTH),
        ('session-client', 'session-client', ExtendedKeyUsageOID.CLIENT_AUTH),
    ):
        key = Ed25519PrivateKey.generate()
        leaf = certificate(key, common_name, ca.subject, signer, usages=(usage,))
        write(directory / f'{name}.crt', leaf.public_bytes(Encoding.PEM))
        write(directory / f'{name}.key', key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    client = ssl.create_default_context(cafile=str(directory / 'ca.crt'))
    client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_3
    client.load_cert_chain(directory / 'session-client.crt', directory / 'session-client.key')
    return client


def read_route(client, port, token, method, path, body=None):
    # Every call opens a new TLS connection, including reads after writes.
    connection = http.client.HTTPSConnection('localhost', port, context=client, timeout=45)
    try:
        connection.request(method, '/workspace/' + path, canonical(body) if body is not None else None,
                           {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        raw = response.read(16385)
        check(len(raw) <= 16384 and response.length in (0, None), 'bounded route response required')
        payload = json.loads(raw)
        check(not payload.get('audit_degraded'), 'routing evidence unavailable')
        return response.status, payload
    finally:
        connection.close()


def exercise_routes(response, manifest, descriptor, sessions, world_isolation):
    (eligible, _), (ordinary, _) = sessions
    admission = TwentySessions(response, sessions)
    family = admission.families[admission.fingerprint(eligible)]['family']
    directory = response.state / 'world-routing'
    directory.mkdir(mode=0o700)
    client = make_tls(directory)
    operator = Ed25519PrivateKey.generate()
    policy = directory / 'eligibility.json'
    write(policy, sign({'kind': 'decoy-eligibility', 'families': [family]}, operator, routes.DOMAIN))
    write(directory / 'operator.pub', operator.public_key().public_bytes_raw())
    router = routes.Router(directory / 'routes.sqlite', operator, checkpoint_path=directory / 'routes-checkpoint.json')
    journal = DecisionLog(directory / 'decisions.sqlite', operator)
    service = TwentyRouteService(auth_manifest=None, registry=admission, worlds={'decoy': (manifest, descriptor)},
                                router=router, eligibility=routes.Eligibility.load(policy, operator.public_key()),
                                decision_log=journal, pki=directory, port=0, operator_port=0)
    service.admissions = {}
    results = []
    response.attempt.update(world_route_coherence_planned=100)
    try:
        service.serve()
        port = service._servers[0].server_port
        spec = world_lab.require(manifest)
        expected = generate(spec)
        start = '/worlds/' + spec['world_version']

        def run(label, token, method, path, body=None):
            observation = {'slot': len(results) + 1, 'label': label, 'method': method, 'path': path, 'state': 'started'}
            results.append(observation)
            response.attempt.update(world_route_observations=results)
            try:
                status, value = read_route(client, port, token, method, path, body)
                observation.update(state='observed', status=status, correlation=value['correlation'],
                                   branch=value.get('branch'), body_sha256=digest(value))
            except Exception as error:
                observation.update(state='failed', error=type(error).__name__)
                raise
            finally:
                response.attempt.update(world_route_observations=results)
            return status, value

        def real(label):
            status, value = run(label, ordinary, 'GET', 'company')
            check(status == 200 and value['branch'] == routes.REAL
                  and value['record'] == response.enrollment['company'], 'ordinary Twenty access changed')

        real('ordinary-before')
        transition = service.rotate(family, 'decoy')
        service.health.refresh()
        def synthetic(path):
            status, value = run('linked-synthetic', eligible, 'GET', path)
            record = public_world_links(expected[start + '/' + path], start)
            check(status == 200 and value['branch'] == routes.DECOY and value['data'] == record['data']
                  and value['links'] == record['links'], 'routed synthetic relation differs')
            return value

        def follow(value, link):
            path = '/workspace/' + link
            check(path in value['links'], 'synthetic relation missing from the routed response')
            return synthetic(path.removeprefix('/workspace/'))

        company = synthetic('company')
        people = follow(company, 'people')
        person = follow(people, 'people/0')
        follow(person, 'company')
        ticket = public_world_links(expected[start + '/tickets/0'], start)
        for revision in range(50):
            requested = 'closed' if revision % 2 == 0 else 'in_progress'
            status, value = run('coherence-write', eligible, 'POST', 'tickets/0',
                                {'status': requested, 'expected_revision': revision})
            check(status == 200 and value['branch'] == routes.DECOY and value['revision'] == revision + 1
                  and value['status'] == requested, 'routed synthetic write differs')
            status, value = run('coherence-reconnect', eligible, 'GET', 'tickets/0')
            check(status == 200 and value['branch'] == routes.DECOY
                  and value['data'] == ticket['data'] | {'status': requested, 'revision': revision + 1}
                  and value['links'] == ticket['links'], 'reconnected synthetic state differs')
        real('ordinary-during')
        status, value = run('unenrolled-refused', uuid4().hex, 'GET', 'company')
        check(status == 401 and 'record' not in value and 'data' not in value, 'unenrolled routing access returned data')
        service.retire(family, expect_version=transition['route_version'])
        status, value = run('retired-refused', eligible, 'GET', 'company')
        check(status == 503 and value['branch'] == routes.DENY
              and 'record' not in value and 'data' not in value, 'retired route fell back to CRM')
        real('ordinary-after')
        check(router.current(family, verify_chain=True)['state'] == 'retired', 'retired route was not retained')
    finally:
        service.stop()
        router.close()
        admissions = {'receipts': admission.receipts, 'requests': service.admissions, 'families': admission.families}
        write(directory / 'admissions.json', admissions)
    check(response.current_origin() == response.origin and journal.verify(operator.public_key()),
          'routing evidence or native origin changed')
    decisions = [entry['value']['decision'] for entry in journal.entries()]
    check([row['correlation'] for row in decisions] == [row['correlation'] for row in results]
          and set(service.admissions) == {row['correlation'] for row in results}, 'routing receipts could not be reconciled')
    world_events = json.loads((world_lab.state(manifest) / 'world-events.json').read_bytes())
    routed = {row['value']['correlation']: row['value'] for row in world_events
              if row['value']['actor'] == 'routed_session'}
    for decision, result in zip(decisions, results, strict=True):
        correlation = result['correlation']
        nonce = service.admissions[correlation]
        verified = admission.receipts.get(nonce)
        if result['label'] == 'unenrolled-refused':
            check(nonce is None and 'family' not in decision, 'unenrolled receipt unexpectedly admitted')
            continue
        check(verified is not None and decision['branch'] == result['branch'] and decision['status'] == result['status']
              and decision['method'] == result['method']
              and decision['workspace_path_sha256'] == sha256(result['path'].encode()).hexdigest()
              and decision['family'] == admission.families[verified['value']['session_sha256']]['family'],
              'native admission and route decision differ')
        if result['branch'] == routes.DECOY:
            observed = routed.pop(correlation)
            alias = sha256(decision['family'].encode()).hexdigest()[:12]
            check(observed['status'] == result['status'] and observed['family_alias'] == alias
                  and observed['method'] == result['method']
                  and observed['path_sha256'] == sha256((start + '/' + result['path']).encode()).hexdigest(),
                  'world observer decision differs')
    check(not routed, 'unmatched routed world observations')
    evidence = sign({
        'schema': 'twenty-guarded-routed-world-v1', 'origin_sha256': admission.origin,
        'world_isolation_sha256': digest(world_isolation), 'transition': transition,
        'observations': results,
        'admissions_sha256': digest(admissions),
        'world_chain': world_lab.verify_events(manifest), 'journal_sha256': digest(journal.entries()),
    }, response.owner, DOMAIN)
    write(response.state / 'world-routing.json', evidence)
    response.attempt.update(world_routing_sha256=digest(evidence), world_route_coherence_verified=100)
