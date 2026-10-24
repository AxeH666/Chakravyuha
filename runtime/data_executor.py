"""Finite mTLS Unix-socket data interface inside the trusted executor boundary.

No SQL, transaction handle, timeout setting, target PID or database password is
accepted from an application. The native one-use grant still binds role, action,
resource and payload inside the actual effect transaction.
"""

import json
import re
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import psycopg
from psycopg_pool import ConnectionPool

from chakravyuh.authorization import peer
from chakravyuh.evidence import canonical
from runtime.transport import UnixTLSServer


class Handler(BaseHTTPRequestHandler):
    timeout = 1

    def do_POST(self):
        status, value = 403, {'error': 'data operation denied'}
        try:
            caller = peer(self.connection)
            lengths = self.headers.get_all('Content-Length', [])
            if (caller != 'business-'+self.server.scope or self.path != '/perform'
                    or len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 20000
                    or self.headers.get('Transfer-Encoding') or self.headers.get_content_type() != 'application/json'):
                raise ValueError('invalid finite operation')
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result: raise ValueError('duplicate field')
                    result[key] = value
                return result
            request = json.loads(self.rfile.read(int(lengths[0])), object_pairs_hook=unique)
            if (not isinstance(request, dict) or set(request) != {'operation', 'capability', 'payload'}
                    or not isinstance(request['operation'], str) or not re.fullmatch(r'[a-f0-9]{32}', request['operation'])
                    or not isinstance(request['capability'], str) or not re.fullmatch(r'[a-f0-9]{64}', request['capability'])):
                raise ValueError('invalid finite operation')
            payload = request['payload']
            if payload is not None and (not isinstance(payload, dict) or set(payload) != {'ciphertext'}
                    or not isinstance(payload['ciphertext'], str) or len(payload['ciphertext']) > 16384
                    or not re.fullmatch(r'vault:v[0-9]+:[A-Za-z0-9+/=]+', payload['ciphertext'])):
                raise ValueError('invalid payload')
            with self.server.pool.connection() as db:
                row = db.execute('SELECT * FROM business.perform(%s,%s,%s::jsonb)',
                    (request['operation'], request['capability'], json.dumps(payload) if payload is not None else None)).fetchone()
            status, value = 200, {'effect': list(row)}
        except (ValueError, RecursionError, psycopg.errors.InsufficientPrivilege):
            pass
        except (OSError, psycopg.Error) as error:
            code = error.sqlstate if isinstance(error, psycopg.Error) and error.sqlstate in ('55P03', '57014') else None
            status, value = 503, {'error': 'data outcome unknown', 'native_code': code}
        raw = canonical(value)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass


class Server(UnixTLSServer):
    max_workers = 2


def create(context, scope):
    if scope not in ('a','b'): raise ValueError('unknown executor scope')
    path = Path('/run/data-rpc')/scope/'executor.sock'
    # A stale owned socket from an explicit executor restart is not an active
    # backend/operation receipt. Native fencing remains responsible for effects.
    if path.exists():
        if path.is_symlink() or not path.is_socket(): raise ValueError('invalid executor socket')
        path.unlink()
    server = Server(str(path), Handler)
    path.chmod(0o600)
    server.context = context
    server.scope = scope
    server.pool = ConnectionPool(kwargs={'host': '/run/resource-pg', 'dbname': 'company',
        'user': 'app_'+scope, 'password': Path('/run/keys/data-'+scope+'.password').read_text().strip(),
        'connect_timeout': 2, 'options': '-c statement_timeout=500 -c lock_timeout=200 -c idle_in_transaction_session_timeout=1000'},
        min_size=1, max_size=2, num_workers=1, timeout=.3, max_waiting=2, open=True)
    return server
