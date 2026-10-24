import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from runtime import world_server as world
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
        connection=world.Connection(self.path,timeout=3)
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
