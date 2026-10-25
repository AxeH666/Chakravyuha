"""Finite synthetic world and local Unix HTTP service. No real-data import path."""
import argparse
import hashlib
import json
import os
import re
import socket
import socketserver
import sqlite3
import threading
import time
from types import SimpleNamespace
from http.server import BaseHTTPRequestHandler
from pathlib import Path

SCHEMA = 'synthetic-world-v1'
FIELDS = {'schema', 'decoy_seed', 'world_version', 'credential_version', 'route_version', 'sandbox_instance_id'}
SOCKET = '/ingress/world.sock'
DATABASE = '/work/world.sqlite'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def version(seed):
    if not isinstance(seed, str) or not re.fullmatch('[a-f0-9]{32}', seed):
        raise ValueError('invalid world seed')
    return 'w-' + hashlib.sha256((SCHEMA + ':' + seed).encode()).hexdigest()[:24]


def validate(spec):
    if (not isinstance(spec, dict) or set(spec) != FIELDS or spec['schema'] != SCHEMA
            or spec['world_version'] != version(spec['decoy_seed'])
            or type(spec['credential_version']) is not int or spec['credential_version'] != 1
            or type(spec['route_version']) is not int or spec['route_version'] != 1
            or not isinstance(spec['sandbox_instance_id'], str)
            or not re.fullmatch('[a-f0-9]{32}', spec['sandbox_instance_id'])):
        raise ValueError('invalid synthetic world binding')
    return spec


def generate(spec):
    validate(spec)
    seed = spec['decoy_seed']
    suffix = hashlib.sha256(seed.encode()).hexdigest()[:8]
    base = '/worlds/' + spec['world_version']
    paths = {key: base + '/' + key for key in ('company', 'projects', 'people', 'invoices', 'documents', 'files', 'tickets')}
    company_id = 'org-' + suffix
    records = {}
    def add(path, data, links):
        records[path] = {'data': data, 'links': links}
    add(paths['company'], {'id': company_id, 'name': 'Meridian ' + suffix,
                          'domain': suffix + '.example.invalid'}, list(paths.values())[1:])
    collections = {name: [] for name in paths if name != 'company'}
    for i in range(8):
        person = paths['people'] + '/' + str(i)
        project = paths['projects'] + '/' + str(i)
        invoice = paths['invoices'] + '/' + str(i)
        document = paths['documents'] + '/' + str(i)
        file = paths['files'] + '/' + str(i)
        ticket = paths['tickets'] + '/' + str(i)
        key = 'svc_' + hashlib.sha256((seed + ':credential:' + str(i)).encode()).hexdigest()
        add(person, {'id': 'person-' + suffix + '-' + str(i), 'company_id': company_id,
                     'name': ['Ada', 'Lin', 'Sam', 'Mira', 'Kai', 'Noor', 'Jo', 'Ravi'][i],
                     'email': 'user' + str(i) + '@' + suffix + '.example.invalid'}, [paths['company'], project])
        add(project, {'id': 'project-' + suffix + '-' + str(i), 'company_id': company_id,
                      'owner': person, 'title': 'Operations release ' + str(i)}, [person, invoice, document, ticket])
        add(invoice, {'id': 'invoice-' + suffix + '-' + str(i), 'project': project,
                      'amount_minor': 12000 + i * 1700, 'currency': 'USD'}, [project, paths['company']])
        add(document, {'title': 'Release runbook ' + str(i),
                       'text': 'Project ' + project + ' uses configuration ' + file + '. Track work at ' + ticket + '.'}, [project, file, ticket])
        add(file, {'path': '/srv/meridian/releases/' + suffix + '/service-' + str(i) + '.json',
                   'content': {'service': project, 'endpoint': 'https://' + suffix + '.example.invalid/api/' + str(i),
                               'api_key': key, 'owner': person}}, [project, person])
        add(ticket, {'id': 'ticket-' + suffix + '-' + str(i), 'project': project,
                     'status': 'open', 'revision': 0}, [project, person])
        for name in collections:
            collections[name].append(paths[name] + '/' + str(i))
    for name, links in collections.items():
        add(paths[name], {'items': links}, links)
    add(base, {'company': paths['company'], 'collections': paths}, list(paths.values()))
    if any(link not in records for record in records.values() for link in record['links']):
        raise ValueError('impossible synthetic reference')
    return records


def provenance(spec):
    records = generate(spec)
    return {path: {'classification': 'synthetic', 'world_version': spec['world_version'],
                   'initial_sha256': hashlib.sha256(canonical(value)).hexdigest()}
            for path, value in records.items()}


def initialize(spec, database=DATABASE, files='/work/files'):
    records = generate(spec)
    # Fresh tmpfs only. No arbitrary persisted/imported records are accepted.
    with sqlite3.connect(database, timeout=.2) as db:
        db.execute('CREATE TABLE tickets(path TEXT PRIMARY KEY, status TEXT NOT NULL, revision INTEGER NOT NULL)')
        db.executemany('INSERT INTO tickets VALUES(?,?,?)',
                       [(p, 'open', 0) for p in records if '/tickets/' in p])
        db.execute('CREATE TABLE budget(id INTEGER PRIMARY KEY CHECK(id=1), writes INTEGER NOT NULL)')
        db.execute('INSERT INTO budget VALUES(1,0)')
    directory = Path(files)
    directory.mkdir(mode=0o700)
    for path, record in records.items():
        if '/files/' in path:
            (directory / (path.rsplit('/', 1)[1] + '.json')).write_bytes(canonical(record['data']['content']))
    return records


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    timeout = 1

    def do_GET(self):
        self.handle_request('GET')

    def do_POST(self):
        self.handle_request('POST')

    def handle_request(self, method):
        status, value = 400, {'error': 'invalid request'}
        try:
            ids = self.headers.get_all('X-Correlation-ID', [])
            if len(ids) != 1 or not re.fullmatch('[a-f0-9]{32}', ids[0]):
                raise ValueError('correlation required')
            correlation = ids[0]
            if self.headers.get('Transfer-Encoding') or len(self.path) > 256:
                raise ValueError('unbounded request')
            lengths = self.headers.get_all('Content-Length', [])
            if method == 'GET':
                if lengths not in ([], ['0']):
                    raise ValueError('GET body forbidden')
                record = self.server.records.get(self.path)
                if record is None:
                    status, value = 404, {'error': 'unknown world or reference'}
                else:
                    value = json.loads(canonical(record))
                    if '/tickets/' in self.path:
                        with sqlite3.connect(self.server.database, timeout=.2) as db:
                            row = db.execute('SELECT status,revision FROM tickets WHERE path=?', (self.path,)).fetchone()
                        value['data'].update(status=row[0], revision=row[1])
                    status = 200
            else:
                if len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 256:
                    raise ValueError('bounded body required')
                def unique(pairs):
                    result = {}
                    for key, val in pairs:
                        if key in result:
                            raise ValueError('duplicate field')
                        result[key] = val
                    return result
                body = json.loads(self.rfile.read(int(lengths[0])), object_pairs_hook=unique)
                if (not isinstance(body, dict) or set(body) != {'status', 'expected_revision'}
                        or body['status'] not in ('open', 'in_progress', 'closed')
                        or type(body['expected_revision']) is not int or not 0 <= body['expected_revision'] <= 256):
                    raise ValueError('finite synthetic update required')
                if self.path not in self.server.records or '/tickets/' not in self.path:
                    status, value = 404, {'error': 'unknown writable reference'}
                else:
                    with sqlite3.connect(self.server.database, timeout=.2) as db:
                        db.execute('BEGIN IMMEDIATE')
                        count = db.execute('SELECT writes FROM budget WHERE id=1').fetchone()[0]
                        if count >= 256:
                            status, value = 429, {'error': 'world write budget exhausted'}
                        else:
                            changed = db.execute('UPDATE tickets SET status=?,revision=revision+1 WHERE path=? AND revision=?',
                                                 (body['status'], self.path, body['expected_revision'])).rowcount
                            if not changed:
                                status, value = 409, {'error': 'stale revision'}
                            else:
                                db.execute('UPDATE budget SET writes=writes+1 WHERE id=1')
                                status, value = 200, {'status': body['status'], 'revision': body['expected_revision'] + 1}
            value = dict(value, binding=self.server.spec, correlation_id=correlation)
        except (ValueError, TypeError, RecursionError, UnicodeError):
            pass
        except (OSError, sqlite3.Error):
            status, value = 503, {'error': 'world unavailable'}
        raw = canonical(value)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass


class Server(socketserver.UnixStreamServer):
    # Single bounded worker; the router supplies per-session admission in PR15.
    request_queue_size = 4
    def process_request(self, request, address):
        def expire():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer = threading.Timer(2, expire)
        timer.daemon = True
        timer.start()
        try:
            super().process_request(request, address)
        finally:
            timer.cancel()

    def handle_error(self, *_):
        pass


def serve(spec):
    os.umask(0o077)
    validate(spec)
    records = initialize(spec)
    context = SimpleNamespace(spec=spec, records=records, database=DATABASE)
    # The ingress bind is read-only. Only the owner creates a listener; this
    # isolated worker connects back and handles one finite HTTP exchange.
    # It cannot create files, sockets or links on the host-backed mount.
    while True:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(.2)
            try:
                connection.connect(SOCKET)
            except OSError:
                time.sleep(.025)
                continue
            def expire(peer=connection):
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = threading.Timer(2, expire)
            timer.daemon = True
            timer.start()
            try:
                connection.settimeout(1)
                Handler(connection, '', context)
            except OSError:
                pass
            finally:
                timer.cancel()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('serve',))
    parser.parse_args()
    serve(json.loads(Path('/world.json').read_text()))
