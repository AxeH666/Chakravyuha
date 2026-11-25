"""Private mTLS read interface for enrolled Docker assets.

Only this trusted integration has the local daemon socket. By default it is
read only. Explicit --enable-stop requires independent authority keys and a
persistent single-use claim store. No generic Docker route is exposed.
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
from chakravyuh.adapters.workload import StopController, POLICY_ID
from chakravyuh.response_broker import BrokerDenied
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
    def __init__(self, registry_path, owner_public, system, log, engine=None, controller=None):
        self.path, self.public, self.system, self.log = registry_path, owner_public, system, log
        self.engine = engine or Engine()
        self.controller = controller

    def mutate(self, role, body):
        if self.controller is None:
            raise BrokerDenied('stop capability disabled')
        return self.controller.dispatch(role, body)

    def dispatch(self, role, body):
        if role not in {'adapter-observer', 'adapter-verifier'}:
            raise RegistrationDenied('client role denied')
        if not isinstance(body, dict):
            raise RegistrationDenied('finite request required')
        envelope = read_current(self.path, self.public, self.system)
        observer = DockerObserver(envelope, self.public, self.engine, self.log)
        if body == {'operation': 'describe'}:
            result = observer.describe()
            if self.controller is not None:
                result['capabilities']['stop_registered_workload'] = 'implemented; active owner window and independent approval required'
                result['actions'] = ['stop_registered_workload']
                result['policy'] = POLICY_ID
                result['qualification'] = 'owned lab only; current eligibility checked at dispatch'
            return result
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
        limit = 16384 if self.path == '/dispatch' else 1024
        if (self.path not in {'/observe', '/dispatch'} or len(lengths) != 1 or not lengths[0].isdigit()
                or not 1 <= int(lengths[0]) <= limit
                or any(self.headers.get_all(k) for k in ('Transfer-Encoding', 'Expect', 'Upgrade', 'Trailer'))):
            return self.respond(400, {'state': 'refused', 'reason': 'finite_request_required'})
        subject = dict(item for group in self.connection.getpeercert().get('subject', ()) for item in group)
        try:
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError('incomplete request')
            body = decode(raw)
            if (self.path == '/dispatch' and subject.get('commonName') == 'adapter-broker'
                    and self.server.host.controller is not None and isinstance(body, dict)
                    and set(body) == {'operation','ticket'} and body['operation'] == 'stop'):
                # Framing/body still use the three-second budget. A registered
                # broker's fixed stop can await the owner's <=120s grace period.
                with self.server.deadline_lock:
                    self.server.deadlines[self.connection].rearm(135)
            method = self.server.host.mutate if self.path == '/dispatch' else self.server.host.dispatch
            result = method(subject.get('commonName'), body)
            self.respond(200, result)
        except (RegistrationDenied, BrokerDenied):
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
    parser.add_argument('--enable-stop', action='store_true')
    parser.add_argument('--broker-public', type=Path)
    parser.add_argument('--operator-public', type=Path)
    parser.add_argument('--verifier-public', type=Path)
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
    controller = None
    if args.enable_stop:
        if not all((args.broker_public, args.operator_public, args.verifier_public)):
            parser.error('stop requires broker, operator and verifier public keys')
        controller = StopController(registry_path=args.registry, owner_public=public, system=args.system,
            engine=Engine(), path=args.state/'claims.sqlite',
            broker_public=Ed25519PublicKey.from_public_bytes(args.broker_public.read_bytes()),
            operator_public=Ed25519PublicKey.from_public_bytes(args.operator_public.read_bytes()),
            observation_public=log.key.public_key(),
            verifier_public=Ed25519PublicKey.from_public_bytes(args.verifier_public.read_bytes()),
            receipt_key=Ed25519PrivateKey.from_private_bytes((args.keys/'receipt.key').read_bytes()))
    server.host = Host(args.registry, public, args.system, log, controller=controller)
    print(canonical({'state':'adapter_ready', 'authority':'windowed_stop' if controller else 'read_only'}).decode(), flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
