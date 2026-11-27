"""Fixture-local wiring for the Twenty native credential response roles."""

from copy import deepcopy
import json
import subprocess
import time
from urllib.parse import urlsplit
import uuid

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from cryptography.x509.oid import ExtendedKeyUsageOID

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.adapters import credential_response as response
from chakravyuh.adapters.workload import sign
from chakravyuh.evidence import canonical, digest
from tools.application_profiles import private_json, save_private
from tools.qualify_docker_observation import IMAGE, ROOT, write
from tools.twenty_ingress_lab import DOCKER, IngressLab, bind_mount, call, certificate, verify_origin


class ResponseLab(IngressLab):
    def __init__(self, state, enrollment, origin, attempt, *, owner=None):
        super().__init__(state, enrollment, origin, attempt, owner=owner)
        self.cluster_profile = {
            'origin': enrollment['deployment']['origin'],
            'origin_host': urlsplit(enrollment['deployment']['origin']).netloc,
            'workspace_id': enrollment['workspace_id'],
            'company': enrollment['company'], 'origin_binding': origin,
        }
        self.operations = [*bind_mount(ROOT / 'chakravyuh', '/opt/chakra/chakravyuh'),
                           *bind_mount(ROOT / 'tools', '/opt/chakra/tools'),
                           *bind_mount(ROOT / 'runtime', '/opt/chakra/runtime'),
                           '--env', 'PYTHONPATH=/opt/chakra', '--entrypoint', 'python']
        self.role_files = {}

    def current_origin(self):
        return verify_origin(self.enrollment, self.origin['network'])

    def role_directory(self, role):
        directory = self.secrets / role
        directory.mkdir(mode=0o700)
        self.role_files[role] = directory
        return directory

    def probe_container(self, role, directory, material, network, *, writable=False):
        return self.start_container(role, network, [
            *bind_mount(directory, '/run/keys'),
            *bind_mount(material, '/run/owned', writable=writable),
            *self.operations, IMAGE, '-c', 'import time;time.sleep(7200)',
        ])

    def native_call(self, role, operation, *, request=None):
        self.check_owner('workload', self.containers[role])
        pipe = ['-i'] if request is not None else []
        result = subprocess.run(
            [*DOCKER, 'exec', *pipe, self.containers[role], 'python', '-m',
             'tools.twenty_response_probe', operation], input=canonical(request) if pipe else None,
            capture_output=True, timeout=35, check=False,
        )
        if result.returncode:
            write(self.state / f'failed-{role}-{operation}-{uuid.uuid4().hex}.json', {
                'returncode': result.returncode,
                'stderr': result.stderr[:8192].decode(errors='replace'),
            })
            raise RuntimeError('native response role command failed')
        return json.loads(result.stdout)

    def provision(self, accounts, *, elapsed=False):
        directory = self.role_directory('provisioner')
        material = self.state / 'provision'
        material.mkdir(mode=0o700)
        write(directory / 'accounts.json', accounts)
        write(directory / 'profile.json', self.cluster_profile | {
            'integration_role': self.enrollment['roles']['integration'], 'run_id': self.instance,
            'fresh_sibling': elapsed,
        })
        cid = self.probe_container('provisioner', directory, material, self.origin['network'],
                                   writable=True)
        data = self.native_call('provisioner', 'provision')
        self.attempt.update(native_provisioning=data)
        native = private_json(material / 'setup-result.json')
        call('rm', '-f', cid)
        del self.containers['provisioner']
        return native

    def issue_control_credentials(self, roles):
        root = Ed25519PrivateKey.generate()
        ca = certificate(root, 'credential-response-ca', None, root)
        credentials = {
            'writer': ('writer', 'writer', (ExtendedKeyUsageOID.SERVER_AUTH,)),
            'controller': ('credential-broker', 'client', (ExtendedKeyUsageOID.CLIENT_AUTH,)),
            'outsider': ('credential-observer', 'client', (ExtendedKeyUsageOID.CLIENT_AUTH,)),
        }
        for role, (subject, filename, usages) in credentials.items():
            directory = roles[role]
            leaf = Ed25519PrivateKey.generate()
            cert = certificate(leaf, subject, ca.subject, root, usages=usages)
            write(directory / 'ca.crt', ca.public_bytes(Encoding.PEM))
            write(directory / (filename + '.crt'), cert.public_bytes(Encoding.PEM))
            write(directory / (filename + '.key'),
                  leaf.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    def setup_response(self, setup, native_key, *, changed_origin=False, elapsed=False):
        self.enrollment = deepcopy(self.enrollment)
        self.enrollment['keys']['target'] = native_key
        if elapsed:
            self.enrollment['keys']['sibling'] = setup['keys']['sibling']
        self.enrollment['principals']['business']['session'] = setup['sessions']['business']
        self.start()
        self.response_keys = {name: Ed25519PrivateKey.generate()
                              for name in ('operator', 'broker', 'receipt', 'verifier', 'business')}
        self.response_keys.update({'owner': self.owner, 'witness': self.witness})
        public = {name: key.public_key() for name, key in self.response_keys.items()}
        grant = {
            'schema': 'application-credential-grant-v1', 'policy': response.POLICY_ID,
            'deployment': self.binding['deployment'], 'workspace': self.binding['workspace'],
            'incident': self.binding['incident'], 'revision': ingress.revision(self.binding),
            'resource': self.binding['company'], 'credential': native_key['id'],
            'sibling': self.enrollment['keys']['sibling']['id'], 'writer': uuid.uuid4().hex,
            'starts_ns': time.time_ns(), 'expires_ns': time.time_ns() + 300_000_000_000,
            'origin_sha256': digest(self.origin),
        }
        self.grant_template = grant
        self.grant = None if elapsed else sign(grant, self.owner, response.GRANT_DOMAIN)
        self.inputs = self.state / 'response-inputs'
        self.inputs.mkdir(mode=0o700)
        write(self.inputs / 'active-grant.json', self.grant)
        roles = {r: self.role_directory(r)
                 for r in ('writer', 'controller', 'outsider', 'business', 'readback')}
        self.issue_control_credentials(roles)
        for name in ('owner', 'witness', 'operator', 'broker', 'verifier'):
            write(roles['writer'] / f'{name}.pub', public[name].public_bytes_raw())
        write(roles['writer'] / 'receipt.key', self.response_keys['receipt'].private_bytes_raw())
        writer_origin = deepcopy(self.origin)
        if changed_origin:
            for binding in writer_origin['bindings']:
                if binding['service'] == 'server':
                    binding['id'] = uuid.uuid4().hex + uuid.uuid4().hex
        write(roles['writer'] / 'writer.json', {
            'origin_host': self.cluster_profile['origin_host'],
            'session': setup['sessions']['writer']['token'], 'audience': grant['writer'],
            'origin': writer_origin, 'deadline_profile': response.ELAPSED_SCHEMA if elapsed else 'wall-v1',
        })
        write(roles['writer'] / 'active-grant.json', self.grant)
        write(roles['business'] / 'business.key', self.response_keys['business'].private_bytes_raw())
        write(roles['business'] / 'owner.pub', public['owner'].public_bytes_raw())
        write(roles['business'] / 'profile.json', self.cluster_profile | {
            'business': setup['sessions']['business'],
        })
        for name in ('verifier', 'owner', 'witness', 'business', 'receipt'):
            write(roles['readback'] / f'{name}.pub', public[name].public_bytes_raw())
        write(roles['readback'] / 'verifier.key', self.response_keys['verifier'].private_bytes_raw())
        write(roles['readback'] / 'profile.json', self.cluster_profile | {
            'target': native_key, 'sibling': self.enrollment['keys']['sibling'],
            'reader': setup['keys']['reader'],
        })
        control = self.network('response')
        journal = self.state / 'writer-journal'
        journal.mkdir(mode=0o700)
        writer = self.start_container('writer', control, [
            *bind_mount(roles['writer'], '/run/keys'), *bind_mount(journal, '/run/journal', writable=True),
            *self.operations, IMAGE, '-m', 'runtime.twenty_credential_writer',
        ])
        call('network', 'connect', self.origin['network'], writer)
        for role in ('controller', 'outsider', 'readback'):
            self.probe_container(role, roles[role], self.inputs,
                                 control if role in ('controller', 'outsider') else self.origin['network'])
        self.business_progress = self.state / 'business-progress'
        self.business_progress.mkdir(mode=0o700)
        self.start_container('business', self.origin['network'], [
            *bind_mount(roles['business'], '/run/keys'), *bind_mount(self.inputs, '/run/owned'),
            *bind_mount(self.business_progress, '/run/progress', writable=True),
            *self.operations, IMAGE, '-c', 'import time;time.sleep(7200)',
        ])
        return public

    def issue_elapsed_grant(self, clock, transport):
        reply = transport.call('epoch', {})
        if reply['status'] != 200 or set(reply['payload']) != {'writer_epoch'}:
            raise RuntimeError('authenticated writer challenge unavailable')
        broker_epoch = clock.challenge()
        start = time.time_ns()
        grant = self.grant_template | {
            'schema': response.ELAPSED_SCHEMA, 'broker_epoch': broker_epoch,
            'writer_epoch': reply['payload']['writer_epoch'], 'starts_ns': start,
            'expires_ns': start + 300_000_000_000,
        }
        self.grant = sign(grant, self.owner, response.GRANT_DOMAIN)
        response.read_grant(self.grant, self.owner.public_key(), start)
        save_private(self.inputs / 'active-grant.json', self.grant)
        save_private(self.role_files['writer'] / 'active-grant.json', self.grant)

    def retire(self):
        self.install_binding(self.binding | {'enabled': False})
        disabled = sign(self.grant['value'] | {'expires_ns': self.grant['value']['starts_ns']},
                        self.owner, response.GRANT_DOMAIN)
        save_private(self.inputs / 'active-grant.json', disabled)
        save_private(self.role_files['writer'] / 'active-grant.json', disabled)


class WriterTransport:
    def __init__(self, lab, *, lose_reply=False):
        self.lab = lab
        self.lose_reply = lose_reply
        self.count = 0
        self.last_ticket = None
        self.last_response = None

    def call(self, operation, body, *, role='controller'):
        save_private(self.lab.inputs / 'writer-rpc.json', body)
        return self.lab.native_call(role, operation)

    def dispatch(self, ticket):
        self.count += 1
        self.last_ticket = ticket
        raw = self.call('dispatch', ticket)
        self.last_response = raw['status']
        if raw['status'] != 200:
            raise OSError('native writer did not return a receipt')
        if self.lose_reply:
            raise OSError('intentionally lost completed native writer reply')
        return raw['payload']

    def status(self, request_id):
        raw = self.call('status', {'request_id': request_id})
        if raw['status'] != 200:
            raise OSError('native writer receipt unavailable')
        return raw['payload']
