"""Owner-operated HTTPS entry point for the Stage 5 admission and upload lab."""

import argparse
import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import ssl
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from chakravyuh.adapters.android_admission import CameraAdmission, GoogleAttestation, MAX_IMAGE
from chakravyuh.adapters.android_photo import PhotoAuthority
from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import canonical, digest
from chakravyuh.response_broker import BrokerDenied, identifier
from chakravyuh.router import RouterFailure
from chakravyuh.vault import Client


ROUTES = {
    '/android/v1/challenge': set(),
    '/android/v1/admit': {'nonce', 'chain', 'signature'},
    '/android/v1/upload-challenge': {'token'},
    '/android/v1/upload': {'token', 'nonce', 'collection', 'image', 'signature'},
}
PHOTO_ROUTES = {
    '/android/v1/photo/status': {'token'},
    '/android/v1/photo/request': {'token', 'session', 'request'},
    '/android/v1/photo/arm': {'token', 'nonce', 'signature'},
    '/android/v1/photo/poll': {'token', 'nonce', 'session', 'signature'},
    '/android/v1/photo/claim': {'token', 'nonce', 'session', 'request', 'signature'},
    '/android/v1/photo/watch': {'token', 'nonce', 'session', 'request', 'signature'},
    '/android/v1/photo/close': {'token', 'nonce', 'session', 'signature'},
    '/android/v1/photo/upload': {'token', 'nonce', 'request', 'collection', 'image', 'signature'},
}


def photo_from_vault(admission, fixture, manifest):
    from chakravyuh.runtime import RuntimeFailure

    config = _decode(_private(fixture / 'photo.json').read_bytes())
    if not isinstance(config, dict) or set(config) != {'ciphertext', 'operators'}:
        raise RuntimeFailure('invalid Android photo Vault configuration')
    client = Client(manifest, identity='android-photo-service')
    client.login('android-photo-service')
    try:
        decrypted = client.require('POST', 'transit/decrypt/android-photo-signing', {
            'ciphertext': config['ciphertext'],
        })
        key = serialization.load_der_private_key(
            base64.b64decode(decrypted['data']['plaintext'], validate=True), password=None,
        )
        return PhotoAuthority(admission, key, config['operators'])
    finally:
        client.require('POST', 'auth/token/revoke-self')


def read_actual_hex(value, limit):
    if not isinstance(value, str) or not 2 <= len(value) <= limit * 2 or len(value) % 2:
        raise ValueError('invalid encoding size')
    raw = bytes.fromhex(value)
    if raw.hex() != value:
        raise ValueError('noncanonical hex')
    return raw


class AdmissionHandler(BaseHTTPRequestHandler):
    server_version = 'ChakraAndroidLab'
    sys_version = ''

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args):
        pass

    def _send(self, code, value):
        body = canonical(value)
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        allowed = ROUTES.get(self.path)
        if allowed is None and self.server.photo is not None:
            allowed = PHOTO_ROUTES.get(self.path)
        if allowed is None:
            self._send(HTTPStatus.NOT_FOUND, {'status': 'unavailable'})
            return
        fields = None
        try:
            lengths = self.headers.get_all('Content-Length', [])
            if (len(lengths) != 1 or len(lengths[0]) > 7 or not lengths[0].isascii()
                    or not lengths[0].isdecimal() or 'Transfer-Encoding' in self.headers
                    or self.headers.get_all('Content-Type') != ['application/json']):
                raise ValueError('finite JSON body required')
            size = int(lengths[0])
            limit = MAX_IMAGE * 2 + 2048 if self.path.endswith('/upload') else 133_120
            if not 2 <= size <= limit:
                raise ValueError('body outside lab bounds')
            data = self.rfile.read(size)
            if len(data) != size:
                raise ValueError('incomplete request')
            fields = _decode(data)
            if not isinstance(fields, dict) or set(fields) != allowed:
                raise ValueError('unexpected request fields')
            if self.path == '/android/v1/photo/watch':
                fields['signature'] = read_actual_hex(fields['signature'], 72)
                owner = self.server.photo.watch(**fields)
                self.stream_photo(owner, fields['session'], fields['request'])
                return
            result = self.dispatch(fields)
        except (ValueError, OSError, RecursionError, RouterFailure):
            self.record_backend(fields, None)
            self._send(HTTPStatus.FORBIDDEN, {'status': 'refused'})
            return
        self.record_backend(fields, result)
        code = HTTPStatus.FORBIDDEN if result.get('status') == 'denied' else HTTPStatus.OK
        self._send(code, result)

    def record_backend(self, fields, result):
        log = self.server.evidence
        if log is None or not isinstance(fields, dict):
            return
        nonce = fields.get('nonce')
        if self.path == '/android/v1/admit' and identifier(nonce, 64):
            kind, outcome, correlation = 'admission', 'admitted' if result else 'refused', nonce
        elif self.path == '/android/v1/upload' and identifier(nonce, 64):
            kind, outcome, correlation = 'upload', 'allowed' if result else 'refused', nonce
        elif self.path == '/android/v1/photo/request' and result:
            kind, outcome, correlation = 'photo', result['status'], result['request']
            if outcome not in {'queued', 'denied', 'revoked'}:
                return
        elif self.path == '/android/v1/photo/upload' and result and identifier(fields.get('request')):
            kind, outcome, correlation = 'photo', 'captured', fields['request']
        else:
            return
        try:
            data = {'event': kind, 'outcome': outcome, 'request': correlation}
            if result and identifier(result.get('image_sha256'), 64):
                data['image_sha256'] = result['image_sha256']
            observed = result.get('recorded_ns') if kind == 'photo' else None
            if kind == 'photo' and type(observed) is not int:
                return
            log.record(kind, outcome, correlation, digest(data), observed_ns=observed)
        except (ValueError, OSError, RouterFailure):
            # Recorded effects remain unverified if the reporting role is unavailable.
            pass

    def stream_photo(self, owner, session, request):
        self.send_response(HTTPStatus.OK)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        try:
            while True:
                remaining_ms = self.server.photo.watch_current(owner, session, request)
                self.wfile.write(remaining_ms.to_bytes(4, 'big'))
                self.wfile.flush()
                time.sleep(0.08)
        except (BrokerDenied, OSError):
            pass

    def dispatch(self, fields):
        admission = self.server.admission
        if self.path in PHOTO_ROUTES:
            if 'signature' in fields:
                fields['signature'] = read_actual_hex(fields['signature'], 72)
            if 'image' in fields:
                fields['image'] = read_actual_hex(fields['image'], MAX_IMAGE)
            handler = self.path.rsplit('/', 1)[1]
            result = getattr(self.server.photo, handler)(**fields)
            return result if result is not None else {'status': 'closed'}
        if self.path.endswith('/challenge'):
            return admission.challenge()
        if self.path.endswith('/admit'):
            nonce, chain = fields['nonce'], fields['chain']
            if not identifier(nonce, 64) or not isinstance(chain, list) or not 2 <= len(chain) <= 8:
                raise BrokerDenied('missing Android attestation')
            approval_path = _private(self.server.approvals / f'{nonce}.json')
            with approval_path.open('rb') as file:
                approval = _decode(file.read(2049))
            return admission.admit(nonce, [read_actual_hex(cert, 8192) for cert in chain],
                                   read_actual_hex(fields['signature'], 72), approval)
        if self.path.endswith('/upload-challenge'):
            return admission.upload_challenge(fields['token'])
        return admission.upload(fields['token'], fields['nonce'], fields['collection'],
                                read_actual_hex(fields['image'], MAX_IMAGE),
                                read_actual_hex(fields['signature'], 72))


class LabServer(HTTPServer):
    def __init__(self, address, admission, approvals, tls, *, photo=None, evidence=None):
        self.admission, self.approvals, self.tls = admission, approvals, tls
        self.photo, self.evidence = photo, evidence
        super().__init__(address, AdmissionHandler)

    def get_request(self):
        connection, address = super().get_request()
        try:
            connection.settimeout(5)
            return self.tls.wrap_socket(connection, server_side=True), address
        except (OSError, ssl.SSLError):
            connection.close()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--bind', required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--attestation-verifier', type=Path, required=True)
    parser.add_argument('--photo-vault-manifest', type=Path)
    parser.add_argument('--android-evidence', type=Path)
    args = parser.parse_args()
    address = ip_address(args.bind)
    networks = ('10.', '192.168.', *(f'172.{i}.' for i in range(16, 32)))
    if address.version != 4 or not (address.is_loopback or args.bind.startswith(networks)):
        parser.error('explicit loopback or private IPv4 lab address required')
    fixture = _private(args.fixture, directory=True)
    with _private(fixture / 'binding.json').open('rb') as file:
        binding = _decode(file.read(4096))
    owner_bytes = read_actual_hex(_private(fixture / 'owner.pub').read_text(encoding='ascii').strip(), 32)
    owner_key = Ed25519PublicKey.from_public_bytes(owner_bytes)
    approvals = _private(fixture / 'approvals', directory=True)
    control_path = fixture / 'control.json'
    with _private(control_path).open('rb') as file:
        control = _decode(file.read(4096))
    attestation = GoogleAttestation(args.attestation_verifier)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(fixture / 'tls.pem', _private(fixture / 'tls.key'))
    admission = CameraAdmission(fixture / 'admission.db', binding, owner_key, attestation, control=control)
    photo = None
    evidence = None
    try:
        admission.activate_control()
        if args.photo_vault_manifest is not None:
            source = _private(args.photo_vault_manifest)
            photo = photo_from_vault(admission, fixture, _decode(source.read_bytes()))
        if args.android_evidence:
            from tools.android_camera_view import load_log
            evidence = load_log(args.android_evidence, 'android_backend', admission.binding_sha256,
                                admission.admission_identity)
        with LabServer((args.bind, args.port), admission, approvals, tls, photo=photo, evidence=evidence) as server:
            server.serve_forever()
    finally:
        admission.clock.close()


if __name__ == '__main__':
    main()
