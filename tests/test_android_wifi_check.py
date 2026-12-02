"""Off-device TLS integration. Supply JAVA_HOME pointing at the pinned JDK 21."""

import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from tools import android_wifi_check as check
from tools.prepare_iphone_wifi_check import prepare


ROOT = Path(__file__).resolve().parents[1]
JDK = os.environ.get("JAVA_HOME")


@unittest.skipUnless(JDK and (Path(JDK) / "bin/javac").is_file(), "set JAVA_HOME to the Android lab JDK")
class WirelessCompatibilityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = cls.enterClassContext(tempfile.TemporaryDirectory())
        jbin = Path(JDK) / "bin"
        key = Path(work) / "test.p12"
        subprocess.run([jbin / "keytool", "-genkeypair", "-storetype", "PKCS12", "-alias", "test",
                        "-keystore", key, "-storepass", "fixture-only", "-keyalg", "EC", "-groupname", "secp256r1",
                        "-dname", "CN=Loopback test", "-validity", "1"], check=True, capture_output=True)
        cls.work, cls.jbin = work, jbin
        source = ROOT / "runtime/android/compat/src/org/chakravyuh/compat"
        subprocess.run([jbin / "javac", "-d", work, ROOT / "tests/android/WifiProbeFixture.java",
                        source / "Probe.java", source / "ListenerKey.java", source / "FixtureFile.java", source / "InstallationChallenge.java", source / "FileDemo.java", source / "FileDemoTrust.java",
                        ROOT / "tests/android/FixtureFileTest.java"], check=True)
        cls.launch = [jbin / "java", "-cp", work, "org.chakravyuh.compat.WifiProbeFixture", key]
        process = subprocess.Popen(cls.launch,
                                   stdout=subprocess.PIPE, text=True)
        cls.addClassCleanup(process.stdout.close)
        cls.addClassCleanup(process.wait, 5)
        cls.addClassCleanup(process.kill)
        port, cls.pin, cls.token = process.stdout.readline().split()
        cls.port = int(port)

    def test_private_file_commitment_and_missing_or_damaged_state(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run([self.jbin / "java", "-cp", self.work, "org.chakravyuh.compat.FixtureFileTest", directory],
                           check=True)

    def test_preparation_route_requires_distinct_one_time_mode(self):
        path = "/prepare/" + "e" * 64
        def auth(token):
            return f"Authorization: Bearer {token}\r\n".encode()
        self.assertEqual((409, b""), self.exchange("GET", path, auth(self.token)))
        with subprocess.Popen(self.launch + ["file"], stdout=subprocess.PIPE, text=True) as fixture:
            try:
                port, _, token = fixture.stdout.readline().split()
                def get(route, credential):
                    return self.exchange("GET", route, auth(credential), port=int(port))
                self.assertEqual((403, b""), get(path, "0" * 32))
                self.assertEqual((409, b""), get("/identity/" + "a" * 64, token))
                self.assertEqual(200, get(path, token)[0])
                self.assertEqual((409, b""), get(path, token))
            finally:
                fixture.kill()

    def test_automated_laptop_slots(self):
        with patch("builtins.print") as output:
            self.assertTrue(check.run("127.0.0.1", self.pin, self.token, self.port))
        results = [json.loads(call.args[0]) for call in output.call_args_list]
        self.assertEqual([403, 200, 200, 200, 409], [row["status"] for row in results])

    def test_iphone_measures_three_lookups_and_paired_empty_refusals(self):
        with patch("builtins.print") as output:
            self.assertTrue(check.iphone_preflight("127.0.0.1", self.pin, self.port))
        rows = [json.loads(call.args[0]) for call in output.call_args_list]
        self.assertEqual([200, 403] * 3, [row["status"] for row in rows])
        self.assertEqual(3, len({row["alias"] for row in rows[::2]}))
        self.assertTrue(all(row["response_bytes"] == 0 for row in rows[1::2]))

    def test_iphone_keeps_pin_failures_without_reporting_denials(self):
        with patch("builtins.print") as output:
            self.assertFalse(check.iphone_preflight("127.0.0.1", "0" * 64, self.port))
        rows = [json.loads(call.args[0]) for call in output.call_args_list]
        self.assertEqual(6, len(rows))
        self.assertTrue(all(not row["passed"] and "status" not in row for row in rows))

    def test_prepared_archive_uses_only_reviewed_client_and_public_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "chakra.pyz"
            prepare(package, "192.168.1.7", self.pin)
            with zipfile.ZipFile(package) as bundle:
                self.assertEqual({"__main__.py", "oppo.json", "android_wifi_check.py"}, set(bundle.namelist()))
                self.assertEqual({"address": "192.168.1.7", "pin": self.pin}, json.loads(bundle.read("oppo.json")))
                self.assertEqual((ROOT / "tools/android_wifi_check.py").read_bytes(), bundle.read("android_wifi_check.py"))
                self.assertEqual((ROOT / "tools/iphone_wifi_entry.py").read_bytes(), bundle.read("__main__.py"))
            with self.assertRaises(FileExistsError):
                prepare(package, "192.168.1.7", self.pin)

    def test_pin_substitution(self):
        with self.assertRaisesRegex(ValueError, "No request sent"):
            check.request("127.0.0.1", self.port, "0" * 64, self.token, "a" * 32)

    def exchange(self, method, path, headers=b"", body=b"", *, port=None):
        with check.connect("127.0.0.1", port or self.port) as peer:
            self.assertEqual(check.fingerprint(peer), self.pin)
            peer.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n".encode() + headers + b"\r\n" + body)
            response = http.client.HTTPResponse(peer)
            response.begin()
            return response.status, response.read()

    def test_lookup_returns_new_visible_label_and_no_pairing_secret(self):
        aliases = []
        for version in (1, 2):
            status, body = self.exchange("GET", f"/api/localsend/v{version}/info?fingerprint=" + "a" * 64)
            self.assertEqual(status, 200)
            info = json.loads(body)
            self.assertEqual(self.pin, info["fingerprint"])
            self.assertNotIn(self.token.encode(), body)
            self.assertFalse(info["download"])
            aliases.append(info["alias"])
        self.assertNotEqual(*aliases)

    def test_no_file_or_upload_api(self):
        self.assertEqual((404, b""), self.exchange("GET", "/file"))
        self.assertEqual((400, b""), self.exchange("POST", "/api/localsend/v2/prepare-upload"))

    def test_current_favorite_registration_only_returns_public_lookup(self):
        payload = json.dumps({"alias": "fixture sender", "version": "2.2", "deviceType": "mobile",
                              "fingerprint": "A" * 64, "protocol": "https", "port": 53317}).encode()
        headers = f"content-type: application/json\r\ncontent-length: {len(payload)}\r\n".encode()
        status, body = self.exchange("POST", "/api/localsend/v2/register", headers, payload)
        self.assertEqual(200, status)
        info = json.loads(body)
        self.assertRegex(info["alias"], r"^Chakra-[0-9a-f]{10}$")
        self.assertEqual(self.pin, info["fingerprint"])
        self.assertFalse(info["download"])
        self.assertNotIn(b"fixture sender", body)
        self.assertNotIn(self.token.encode(), body)

    def test_registration_requires_one_bounded_body(self):
        for framing in (b"", b"Content-Length: 0\r\n", b"Content-Length: 4097\r\n",
                        b"Content-Length: 2\r\nContent-Length: 2\r\n",
                        b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n"):
            with self.subTest(framing=framing):
                self.assertEqual((400, b""), self.exchange("POST", "/api/localsend/v2/register",
                                                           b"Content-Type: application/json\r\n" + framing))

    def test_only_private_target_accepted(self):
        self.assertEqual("192.168.1.2", check.private_address("192.168.1.2"))
        for unsupported in ("127.0.0.1", "0.0.0.0", "198.51.100.1", "::1"):
            with self.assertRaises(ValueError):
                check.private_address(unsupported)


    def test_hardware_probe_needs_explicit_mode_correct_code_and_single_use(self):
        path = "/identity/" + "a" * 64
        def auth(token):
            return f"Authorization: Bearer {token}\r\n".encode()
        self.assertEqual((409, b""), self.exchange("GET", path, auth(self.token)))
        with subprocess.Popen(self.launch + ["armed"], stdout=subprocess.PIPE, text=True) as armed:
            try:
                port, pin, token = armed.stdout.readline().split()
                self.assertEqual(self.pin, pin)
                self.assertEqual((403, b""), self.exchange("GET", path, auth(self.token), port=int(port)))
                status, body = self.exchange("GET", path, auth(token), port=int(port))
                self.assertEqual(200, status)
                self.assertEqual({"fixture_nonce": "a" * 64}, json.loads(body))
                self.assertEqual((409, b""), self.exchange("GET", path, auth(token), port=int(port)))
            finally:
                armed.kill()

    def test_named_iphone_is_distinct_ungranted_and_cannot_read_laptop_status(self):
        import hashlib
        import socket
        import ssl
        import base64
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from tools.android_live_file import material, DOMAIN
        from chakravyuh.evidence import digest
        from tools.android_file_wire import request, response
        from tools.prepare_iphone_file_check import prepare as prepare_named

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = os.urandom(4096)
            (root / 'synthetic-resource.bin').write_bytes(data)
            binding = dict(file_sha256=hashlib.sha256(data).hexdigest(), installation_key_sha256='a'*64,
                           tls_sha256=self.pin)
            cfg = root / 'named'
            material(cfg, binding, named_client=True)
            authority = serialization.load_pem_private_key((cfg/'policy/key.pem').read_bytes(), None)
            config = dict(line.split('=', 1) for line in (cfg/'demo.properties').read_text().splitlines())
            self.assertNotEqual(config['reader'], config['iphone'])
            archive = root / 'named.pyz'
            prepare_named(archive, cfg, '192.168.1.7')
            with zipfile.ZipFile(archive) as bundle:
                self.assertEqual((cfg/'iphone/key.pem').read_bytes(), bundle.read('key.pem'))
                self.assertNotIn((cfg/'reader/key.pem').read_bytes(), archive.read_bytes())
                self.assertNotIn((cfg/'policy/key.pem').read_bytes(), archive.read_bytes())
            with subprocess.Popen(self.launch + ['demo', cfg/'demo.properties', root], stdout=subprocess.PIPE,
                                  text=True) as fixture:
                try:
                    port, _, _ = fixture.stdout.readline().split()
                    def get(role, route, *, read=False):
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        context.check_hostname = False
                        context.verify_mode = ssl.CERT_NONE
                        context.load_cert_chain(cfg/role/'cert.pem', cfg/role/'key.pem')
                        with socket.create_connection(('127.0.0.1', int(port)), timeout=4) as raw:
                            with context.wrap_socket(raw, server_hostname='localhost') as peer:
                                self.assertEqual(self.pin, check.fingerprint(peer))
                                request(peer, 'localhost', route)
                                if read:
                                    status, challenge = response(peer, 64)
                                    self.assertEqual(401, status)
                                    revision = '2'*64
                                    message = '|'.join([digest(binding), revision, route, challenge.decode()]).encode()
                                    signature = authority.sign(DOMAIN + message, ec.ECDSA(hashes.SHA256()))
                                    request(peer, 'localhost', route, revision + '.' + base64.b64encode(signature).decode())
                                return response(peer, 4096, terminal=True)
                    route = '/probe/' + '1'*32
                    self.assertEqual((200, data), get('reader', route, read=True))
                    self.assertEqual((403, b''), get('iphone', route))
                    self.assertEqual((403, b''), get('iphone', '/demo-status'))
                    status, body = get('reader', '/demo-status')
                    self.assertEqual(200, status)
                    observed = json.loads(body)
                    self.assertEqual('iphone', observed['last_denied_client'])
                    self.assertEqual(route, observed['last_denied_path'])
                    self.assertEqual(config['policy_revision'], observed['policy_revision'])
                    self.assertEqual(1, observed['iphone_denials'])
                    self.assertEqual(0, observed['anonymous_denials'])
                    self.assertEqual((403, b''), self.exchange('GET', route, port=int(port)))
                    self.assertEqual(1, json.loads(get('reader', '/demo-status')[1])['anonymous_denials'])
                    import io
                    from tools import iphone_file_entry
                    with patch.object(iphone_file_entry, 'private_address', return_value='127.0.0.1'):
                        with patch('builtins.print', wraps=print):
                            log = io.StringIO()
                            self.assertTrue(iphone_file_entry.run(dict(address='127.0.0.1', pin=self.pin,
                                binding=config['binding'], policy_revision=config['policy_revision']),
                                cfg/'iphone/cert.pem', cfg/'iphone/key.pem', log, port=int(port)))
                    rows = [json.loads(line) for line in log.getvalue().splitlines()]
                    observed = json.loads(get('reader', '/demo-status')[1])
                    self.assertEqual(rows[-1]['path'], observed['last_denied_path'])
                    self.assertEqual(4, observed['iphone_denials'])
                    self.assertEqual((200, data), get('reader', route, read=True))
                    foreign = cfg/'unknown'
                    material(foreign, binding)
                    with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
                        get('unknown/reader', route)
                    self.assertEqual(3, len(rows))
                    self.assertTrue(all(row['status'] == 403 and row['response_bytes'] == 0 for row in rows))
                finally:
                    fixture.kill()

    def test_actual_file_read_and_empty_denial_on_same_route(self):
        import base64
        import hashlib
        import socket
        import ssl
        import time
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from tools.android_live_file import DOMAIN, material
        from tools.android_file_wire import request, response
        from chakravyuh.evidence import digest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = os.urandom(4096)
            (root / 'synthetic-resource.bin').write_bytes(data)
            binding = dict(file_sha256=hashlib.sha256(data).hexdigest(), installation_key_sha256='a'*64,
                           tls_sha256=self.pin)
            cfg = root / 'public-config'
            material(cfg, binding)
            authority = serialization.load_pem_private_key((cfg/'policy/key.pem').read_bytes(), None)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.load_cert_chain(cfg/'reader/cert.pem', cfg/'reader/key.pem')
            route = '/probe/' + '1' * 32
            revision = '2' * 64
            with subprocess.Popen(self.launch + ['demo', cfg/'demo.properties', root], stdout=subprocess.PIPE,
                                  text=True) as fixture:
                try:
                    port, pin, _ = fixture.stdout.readline().split()
                    observed = []
                    for mode in ('authorized', 'anonymous', 'replay', 'expired', 'modified', 'authorized'):
                        if mode == 'anonymous':
                            observed.append(self.exchange('GET', route, port=int(port)))
                            continue
                        with socket.create_connection(('127.0.0.1', int(port)), timeout=4) as raw, ctx.wrap_socket(
                                raw, server_hostname='localhost') as peer:
                            self.assertEqual(pin, check.fingerprint(peer))
                            request(peer, 'localhost', route)
                            status, challenge = response(peer, 64)
                            self.assertEqual(401, status)
                            message = '|'.join([digest(binding), revision, route, challenge.decode()]).encode()
                            sig = authority.sign(DOMAIN + message, ec.ECDSA(hashes.SHA256()))
                            if mode == 'replay':
                                sig = previous
                            previous = sig
                            if mode == 'expired':
                                time.sleep(.35)
                            if mode == 'modified':
                                (root/'synthetic-resource.bin').write_bytes(data[::-1])
                            request(peer, 'localhost', route, revision + '.' + base64.b64encode(sig).decode())
                            observed.append(response(peer, 4096, terminal=True))
                            self.assertEqual(b'', peer.recv(1))
                            if mode == 'modified':
                                (root/'synthetic-resource.bin').write_bytes(data)
                    self.assertEqual([(200, data), (403, b''), (403, b''), (403, b''), (403, b''), (200, data)], observed)
                finally:
                    fixture.kill()
