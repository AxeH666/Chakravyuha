import copy
import http.client
import json
import sqlite3
import stat as stat_module
import tempfile
import unittest
from pathlib import Path

from runtime import world_server as world
from chakravyuh.world_lab import WorldConnection, ReverseWorldConnection
from chakravyuh.business import validate_record
from chakravyuh.sessions import Denied


def spec(seed='1'*32):
    return {'schema': world.SCHEMA, 'decoy_seed': seed, 'world_version': world.version(seed),
            'credential_version': 1, 'route_version': 1, 'sandbox_instance_id': '2'*32}


class WorldSchemaTests(unittest.TestCase):
    def test_seed_and_world_binding_cannot_import_external_fields(self):
        for change in ({'decoy_seed': '../secret'}, {'decoy_seed': True}, {'world_version': 'unknown'},
                       {'credential_version': True}, {'route_version': 2}, {'real_secret': 'private'},
                       {'sandbox_instance_id': '../../root'}, {'schema': 'real'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                world.generate(dict(spec(), **change))

    def test_seed_determinism_uniqueness_and_complete_references(self):
        versions, keys = set(), set()
        for i in range(100):
            binding = spec(f'{i:032x}')
            records = world.generate(binding)
            self.assertEqual(records, world.generate(copy.deepcopy(binding)))
            self.assertNotIn(binding['world_version'], versions)
            versions.add(binding['world_version'])
            for path, record in records.items():
                self.assertTrue(all(link in records for link in record['links']))
                self.assertEqual(world.provenance(binding)[path]['classification'], 'synthetic')
                if '/files/' in path:
                    key = record['data']['content']['api_key']
                    self.assertNotIn(key, keys)
                    keys.add(key)
        self.assertEqual(len(keys), 800)

    def test_synthetic_entities_cannot_validate_as_business_truth(self):
        for path, record in world.generate(spec()).items():
            for target in ('customer_a', 'billing_a', 'config_a'):
                with self.subTest(path=path, target=target), self.assertRaises(Denied):
                    validate_record(target, record['data'])

    def test_native_storage_and_file_content_match_seed_and_refuse_reimport(self):
        with tempfile.TemporaryDirectory() as root:
            db = str(Path(root) / 'state.sqlite')
            directory = str(Path(root) / 'files')
            records = world.initialize(spec(), db, directory)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute('SELECT count(*) FROM tickets').fetchone()[0], 8)
            for path, record in records.items():
                if '/files/' in path:
                    file = Path(directory) / (path.rsplit('/',1)[1]+'.json')
                    self.assertEqual(json.loads(file.read_text()), record['data']['content'])
            with self.assertRaises(sqlite3.OperationalError):
                world.initialize(spec('3'*32), db, directory)


class WorldLocalTransportTests(unittest.TestCase):
    """Real Unix/SQLite behavior, separately labeled from Docker acceptance."""
    def setUp(self):
        import threading
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.path = str(root/'socket')
        self.server = world.Server(self.path, world.Handler)
        Path(self.path).chmod(0o600)
        self.server.spec = spec()
        self.server.database = str(root/'state.sqlite')
        self.server.records = world.initialize(spec(), self.server.database, str(root/'files'))
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
        self.thread.start()
        self.ticket = '/worlds/'+spec()['world_version']+'/tickets/0'

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.directory.cleanup()

    def call(self, method='GET', body=None):
        connection=WorldConnection(self.path,timeout=3)
        try:
            connection.request(method,self.ticket,body=body,
                               headers={'X-Correlation-ID':'a'*32, 'Content-Type':'application/json'})
            result=connection.getresponse()
            return result.status,json.loads(result.read())
        finally:
            connection.close()

    def test_duplicate_fields_and_boolean_revisions_do_not_mutate(self):
        for body in ('{"status":"open","status":"closed","expected_revision":0}',
                     '{"status":"closed","expected_revision":true}',
                     '{"status":"closed","expected_revision":0,"secret":"disallowed"}'):
            self.assertEqual(self.call('POST',body)[0],400)
        self.assertEqual(self.call()[1]['data']['revision'],0)

    def test_write_budget_and_stale_revision_preserve_committed_state(self):
        for revision in range(256):
            self.assertEqual(self.call('POST',json.dumps({'status':'closed','expected_revision':revision}))[0],200)
        self.assertEqual(self.call('POST',json.dumps({'status':'open','expected_revision':256}))[0],429)
        self.assertEqual(self.call()[1]['data']['revision'],256)
        self.assertEqual(self.call()[1]['data']['status'],'closed')

    def test_replay_cannot_overwrite_newer_state(self):
        body=json.dumps({'status':'closed','expected_revision':0})
        self.assertEqual(self.call('POST',body)[0],200)
        self.assertEqual(self.call('POST',body)[0],409)
        self.assertEqual(self.call()[1]['data']['status'],'closed')

    def test_incomplete_request_releases_listener_within_absolute_deadline(self):
        import socket,time
        slow=socket.socket(socket.AF_UNIX);slow.settimeout(3);slow.connect(self.path)
        try:
            slow.sendall(b'GET / HTTP/1.0\r\n')
            started=time.monotonic()
            self.assertEqual(self.call()[0],200)
            self.assertLess(time.monotonic()-started,2.8)
        finally:
            slow.close()


class WorldHostPeerTests(unittest.TestCase):
    def test_symlink_peer_is_rejected_before_connection(self):
        import socket
        from chakravyuh.runtime import RuntimeFailure
        with tempfile.TemporaryDirectory() as root:
            target=Path(root)/'target';alias=Path(root)/'alias'
            server=socket.socket(socket.AF_UNIX);server.bind(str(target));server.listen(1)
            target.chmod(0o600);alias.symlink_to(target)
            connection=WorldConnection(alias,timeout=.3)
            try:
                with self.assertRaises(RuntimeFailure):connection.request('GET','/')
                server.settimeout(.05)
                with self.assertRaises(TimeoutError):server.accept()
            finally:
                connection.close();server.close()

    def test_dripping_http10_body_cannot_extend_owner_deadline(self):
        import socket,threading,time
        with tempfile.TemporaryDirectory() as root:
            target=Path(root)/'peer';server=socket.socket(socket.AF_UNIX)
            server.bind(str(target));server.listen(1);target.chmod(0o600)
            def drip():
                peer,_=server.accept()
                with peer:
                    peer.recv(4096)
                    try:
                        peer.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\n')
                        for _ in range(30):
                            peer.sendall(b'x');time.sleep(.03)
                    except OSError:pass
            worker=threading.Thread(target=drip,daemon=True);worker.start()
            connection=WorldConnection(target,timeout=.2);started=time.monotonic()
            try:
                connection.request('GET','/');response=connection.getresponse()
                with self.assertRaises((OSError,ValueError,http.client.IncompleteRead)):
                    response.read(100);connection.deadline.remaining()
                self.assertLess(time.monotonic()-started,.6)
            finally:
                connection.close();server.close();worker.join(timeout=2)

    def test_inode_pin_survives_path_replacement_before_connect(self):
        import socket
        with tempfile.TemporaryDirectory() as root:
            target=Path(root)/'peer';foreign=Path(root)/'foreign'
            original=socket.socket(socket.AF_UNIX);original.bind(str(target));original.listen(1);target.chmod(0o600)
            stranger=socket.socket(socket.AF_UNIX);stranger.bind(str(foreign));stranger.listen(1);foreign.chmod(0o600)
            connection=WorldConnection(target,timeout=.5)
            bind=connection.deadline.bind
            def replace_after_inode_open(sock):
                target.rename(Path(root)/'retained')
                target.symlink_to(foreign)
                bind(sock)
            connection.deadline.bind=replace_after_inode_open
            try:
                connection.connect()
                original.settimeout(.2);peer,_=original.accept();peer.close()
                stranger.settimeout(.05)
                with self.assertRaises(TimeoutError):stranger.accept()
            finally:
                connection.close();original.close();stranger.close()


class WorldReverseConnectionTests(unittest.TestCase):
    """Owner-listens / decoy-dials transport: the storage-safe ingress path.

    These run docker-free by playing the decoy as a same-account dialer. They
    exercise the new ReverseWorldConnection directly (endpoint ownership, peer
    identity, deadline bound, and host-endpoint cleanup) without a decoy.
    """
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.ingress = Path(self.root.name) / 'ingress'
        self.ingress.mkdir(mode=0o700)
        self.sock = self.ingress / 'world.sock'
        self.spec = spec()
        self.dialers = []

    def tearDown(self):
        for thread in self.dialers:
            thread.join(timeout=1)
        self.root.cleanup()

    def _decoy_dialer(self, drip=False):
        import socket, threading, time
        def run():
            peer = socket.socket(socket.AF_UNIX)
            peer.settimeout(0.05)
            started = time.monotonic()
            while True:
                try:
                    peer.connect(str(self.sock))
                    break
                except OSError:
                    if time.monotonic() - started > 5:
                        peer.close()
                        return
                    time.sleep(0.02)
                    continue
            try:
                peer.settimeout(1)
                data = b''
                while b'\r\n\r\n' not in data:
                    chunk = peer.recv(4096)
                    if not chunk:
                        return
                    data += chunk
            except OSError:
                return
            try:
                if drip:
                    peer.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 4096\r\n\r\n')
                    peer.sendall(b'x')
                    while True:
                        time.sleep(0.05)
                        try:
                            peer.sendall(b'x')
                        except OSError:
                            break
                else:
                    body = world.canonical({'binding': self.spec, 'data': {'id': 'reverse'}})
                    head = (b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n'
                            b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n')
                    peer.sendall(head + body)
            finally:
                peer.close()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.dialers.append(thread)

    def call(self, timeout=3):
        connection = ReverseWorldConnection(self.sock, timeout=timeout)
        try:
            connection.request('GET', '/worlds/reverse', headers={
                'X-Correlation-ID': 'a' * 32, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            raw = response.read()
            return response.status, raw
        finally:
            connection.close()

    def test_reverse_endpoint_exchange_and_owner_cleanup(self):
        self._decoy_dialer()
        status, raw = self.call(timeout=3)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)['binding'], self.spec)
        # The owner created this host endpoint; it must not leak onto the host.
        self.assertFalse(any(p.name == 'world.sock' for p in self.ingress.iterdir()))
        self.assertEqual(stat_module.S_IMODE(self.ingress.stat().st_mode), 0o700)

    def test_reverse_dripping_peer_cannot_extend_owner_deadline(self):
        import time
        self._decoy_dialer(drip=True)
        started = time.monotonic()
        with self.assertRaises((OSError, ValueError, http.client.IncompleteRead)):
            self.call(timeout=.4)
        self.assertLess(time.monotonic() - started, 1.2)
        self.assertFalse(any(p.name == 'world.sock' for p in self.ingress.iterdir()))

    def test_reverse_refuses_nonowner_private_ingress(self):
        import chakravyuh.runtime as runtime
        self.ingress.chmod(0o755)  # group/other-reachable: not owner-private
        with self.assertRaises(runtime.RuntimeFailure):
            self.call(timeout=3)
