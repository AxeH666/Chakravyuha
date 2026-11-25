"""Private mTLS read interface for enrolled Docker assets.

Only this trusted integration has the local daemon socket. It exposes no raw
Docker route, registration writer, filesystem reader or lifecycle mutation.
"""

import argparse
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import ssl

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters.docker import DockerObserver, Engine, ObservationLog
from chakravyuh.adapters.registry import RegistrationDenied, read_current
from chakravyuh.evidence import canonical
from runtime.transport import TLSServer


def decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError('duplicate key')
            value[key] = item
        return value
    def invalid(_):
        raise ValueError('invalid constant')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


class Host:
    def __init__(self, registry_path, owner_public, system, log, engine=None):
        self.path, self.public, self.system, self.log = registry_path, owner_public, system, log
        self.engine = engine or Engine()

    def dispatch(self, role, body):
        if role not in {'adapter-observer', 'adapter-verifier'}:
            raise RegistrationDenied('client role denied')
        if not isinstance(body, dict):
            raise RegistrationDenied('finite request required')
        envelope = read_current(self.path, self.public, self.system)
        observer = DockerObserver(envelope, self.public, self.engine, self.log)
        if body == {'operation': 'describe'}:
            return observer.describe()
        if set(body) == {'operation', 'component'} and body['operation'] == 'observe':
            return observer.observe(body['component'])
        raise RegistrationDenied('unsupported operation')


class Handler(BaseHTTPRequestHandler):
    timeout = 3

    def respond(self, status, value):
        raw = canonical(value)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def do_POST(self):
        lengths = self.headers.get_all('Content-Length', [])
        if (self.path != '/observe' or len(lengths) != 1 or not lengths[0].isdigit()
                or not 1 <= int(lengths[0]) <= 1024
                or any(self.headers.get_all(k) for k in ('Transfer-Encoding', 'Expect', 'Upgrade', 'Trailer'))):
            return self.respond(400, {'state': 'refused', 'reason': 'finite_request_required'})
        subject = dict(item for group in self.connection.getpeercert().get('subject', ()) for item in group)
        try:
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError('incomplete request')
            result = self.server.host.dispatch(subject.get('commonName'), decode(raw))
            self.respond(200, result)
        except RegistrationDenied:
            self.respond(403, {'state': 'refused', 'reason': 'role_operation_or_registration_denied'})
        except (ValueError, TypeError, RecursionError):
            self.respond(400, {'state': 'refused', 'reason': 'invalid_request'})
        except Exception:
            self.respond(503, {'state': 'unknown', 'reason': 'observation_unavailable'})

    def do_GET(self):
        self.respond(405, {'state': 'refused', 'reason': 'unsupported_operation'})

    do_DELETE = do_GET
    do_PUT = do_GET
    do_PATCH = do_GET

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', type=Path, required=True)
    parser.add_argument('--owner-public', type=Path, required=True)
    parser.add_argument('--system', required=True)
    parser.add_argument('--keys', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    args = parser.parse_args()
    public = Ed25519PublicKey.from_public_bytes(args.owner_public.read_bytes())
    read_current(args.registry, public, args.system)
    log = ObservationLog(args.state/'observations.sqlite',
        Ed25519PrivateKey.from_private_bytes((args.keys/'observation.key').read_bytes()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(str(args.keys/'server.crt'), str(args.keys/'server.key'))
    context.load_verify_locations(str(args.keys/'ca.crt'))
    server = TLSServer(('0.0.0.0', 8443), Handler)
    server.context = context
    server.host = Host(args.registry, public, args.system, log)
    print('{"state":"observation_ready","authority":"read_only"}', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
