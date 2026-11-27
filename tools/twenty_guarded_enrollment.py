"""Native principal enrollment through the dedicated owner-only provisioning peer."""
import base64
import json
import subprocess
import time

from chakravyuh.evidence import canonical
from tools.qualify_twenty_principals import JSON_HEADERS, TwentyPrincipalLab, qualify
from tools.twenty_origin_guard import ENGINE

# Only the pipe carries request authority. Docker arguments, logs and the readback role receive none.
REQUEST = """
import base64, http.client, ipaddress, json, sys
address, method, path, headers, payload = json.load(sys.stdin)
ip = ipaddress.IPv4Address(address)
if not ip.is_private or ip.is_loopback or ip.is_link_local:
    raise ValueError('expected a private CRM address')
if method not in ('GET', 'PATCH', 'POST') or not (path == '/metadata' or path.startswith('/rest/')):
    raise ValueError('unsupported provisioning request')
connection = http.client.HTTPConnection(str(ip), 3000, timeout=30)
try:
    connection.request(method, path, None if payload is None else json.dumps(payload).encode(), headers)
    response = connection.getresponse()
    raw = response.read(1048577)
    if len(raw) > 1048576 or response.length not in (0, None):
        raise ValueError('bounded complete native response required')
    print(json.dumps([response.status, base64.b64encode(raw).decode()]))
finally:
    connection.close()
"""


class GuardedPrincipals(TwentyPrincipalLab):
    enrollment_filename = 'guarded-bootstrap.json'
    enrollment_schema = 'twenty-guarded-bootstrap-v1'

    def __init__(self, directory, fixture, state, attempt, inspect):
        self.directory = directory
        self.fixture = fixture
        self.origin = fixture['origin']
        self.attempt = attempt
        self.checks = []
        self.inspect = inspect
        self.bindings = state
        self.target = state['services']['provisioner']['id']
        self.address = state['addresses']['server']['origin']

    def native_bindings(self):
        return self.inspect()

    def request(self, method, path, payload=None, token=None):
        if self.native_bindings() != self.bindings:
            raise RuntimeError('enrollment role or native endpoint changed')
        headers = JSON_HEADERS | {'Host': 'server:3000'}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        data = canonical([self.address, method, path, headers, payload])
        started = time.monotonic_ns()
        result = subprocess.run([*ENGINE, 'exec', '-i', self.target, 'python', '-I', '-B', '-c', REQUEST],
                                input=data, capture_output=True, timeout=35)
        if result.returncode:
            raise RuntimeError('private native provisioning request failed')
        status, encoded = json.loads(result.stdout)
        raw = base64.b64decode(encoded, validate=True)
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            body = None
        return status, body, raw, (time.monotonic_ns() - started) / 1e6


def enroll(directory, fixture, state, attempt, inspect):
    lab = GuardedPrincipals(directory, fixture, state, attempt, inspect)
    if inspect() != state:
        raise RuntimeError('private enrollment identity changed')
    started = time.monotonic()
    qualify(lab)
    attempt.update(principal_enrollment_seconds=time.monotonic() - started)
