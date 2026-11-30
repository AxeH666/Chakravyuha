"""Off-device TLS integration. Supply JAVA_HOME pointing at the pinned JDK 21."""

import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import android_wifi_check as check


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
        subprocess.run([jbin / "javac", "-d", work, ROOT / "tests/android/WifiProbeFixture.java",
                        ROOT / "runtime/android/compat/src/org/chakravyuh/compat/Probe.java"], check=True)
        cls.launch = [jbin / "java", "-cp", work, "org.chakravyuh.compat.WifiProbeFixture", key]
        process = subprocess.Popen(cls.launch,
                                   stdout=subprocess.PIPE, text=True)
        cls.addClassCleanup(process.stdout.close)
        cls.addClassCleanup(process.wait, 5)
        cls.addClassCleanup(process.kill)
        port, cls.pin, cls.token = process.stdout.readline().split()
        cls.port = int(port)

    def test_automated_laptop_slots(self):
        with patch("builtins.print") as output:
            self.assertTrue(check.run("127.0.0.1", self.pin, self.token, self.port))
        results = [json.loads(call.args[0]) for call in output.call_args_list]
        self.assertEqual([403, 200, 200, 200, 409], [row["status"] for row in results])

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
