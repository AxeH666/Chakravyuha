"""Measure named iPhone denials using its isolated TLS key and pinned OPPO leaf."""

from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile
import zipfile

if __package__:
    from .android_file_wire import request, response
    from .android_wifi_check import fingerprint, private_address
else:
    from android_file_wire import request, response
    from android_wifi_check import fingerprint, private_address


def run(target, cert, key, log, *, port=45443):
    address = private_address(target['address'])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.load_cert_chain(cert, key)
    passed = True
    for slot in range(3):
        path = '/probe/' + secrets.token_hex(16)
        row = dict(slot=slot + 1, client='iphone', path=path, binding=target['binding'],
                   policy_revision=target['policy_revision'], utc=datetime.now(timezone.utc).isoformat())
        try:
            with socket.create_connection((address, port), timeout=4) as raw, context.wrap_socket(
                    raw, server_hostname=address) as peer:
                if not secrets.compare_digest(fingerprint(peer), target['pin']):
                    raise ValueError('Incorrect OPPO TLS identity')
                request(peer, address, path)
                status, body = response(peer, 4096, terminal=True)
                row.update(status=status, response_bytes=len(body), passed=status == 403 and not body)
        except Exception as error:
            row.update(passed=False, error=type(error).__name__)
        passed = passed and row['passed']
        print(json.dumps(row), file=log, flush=True)
        print(row['slot'], row.get('status', row.get('error')), row.get('response_bytes', 'unknown'), 'bytes')
    return passed


def main():
    # The archive contains only this client's private identity. Its temporary
    # extracted copy retires after the TLS measurements, even on failure.
    with zipfile.ZipFile(sys.argv[0]) as bundle, tempfile.TemporaryDirectory() as temp:
        target = json.loads(bundle.read('oppo.json'))
        paths = []
        for name in ('cert.pem', 'key.pem'):
            path = Path(temp) / name
            with path.open('xb') as out:
                path.chmod(0o600)
                out.write(bundle.read(name))
            paths.append(path)
        with tempfile.NamedTemporaryFile(mode='w', dir=Path.cwd(), delete=False,
                                         prefix='chakra-named-iphone-', suffix='.jsonl') as log:
            passed = run(target, *paths, log)
            print('Receipt:', Path(log.name).name)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
