"""Measure named iPhone denials using its isolated TLS key and pinned OPPO leaf."""

from datetime import datetime, timezone
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
import zipfile

if __package__:
    from .android_file_wire import request, response
    from .android_wifi_check import fingerprint, private_address
else:
    from android_file_wire import request, response
    from android_wifi_check import fingerprint, private_address


def run(target, cert, key, log, *, port=45443, expect='denied', count=3, interval_seconds=0):
    if (expect not in ('allowed', 'denied') or type(count) is not int or not 1 <= count <= 50
            or not isinstance(interval_seconds,(int,float)) or not 0<=interval_seconds<=5):
        raise ValueError('Bounded expected file outcome required')
    address = private_address(target['address'])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.load_cert_chain(cert, key)
    passed = True
    for slot in range(count):
        path = '/probe/' + secrets.token_hex(16)
        row = dict(slot=slot + 1, client='iphone', path=path, binding=target['binding'],
                   policy_revision=target['policy_revision'], utc=datetime.now(timezone.utc).isoformat())
        started=time.monotonic_ns()
        expired=threading.Event();owned=[None];ownership=threading.Lock()
        def stop_owned():
            expired.set()
            with ownership:
                peer=owned[0]
                if peer is not None:
                    try:peer.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                    peer.close()
        def track(peer):
            with ownership:
                owned[0]=peer
                if expired.is_set():
                    peer.close();raise TimeoutError('File observation deadline')
                peer.settimeout(max(.001,5-(time.monotonic_ns()-started)/1e9))
        timer=threading.Timer(5,stop_owned);timer.daemon=True;timer.start()
        try:
            with socket.create_connection((address, port), timeout=4) as raw:
                track(raw)
                with context.wrap_socket(raw,server_hostname=address,do_handshake_on_connect=False) as peer:
                    track(peer);peer.do_handshake()
                    if not secrets.compare_digest(fingerprint(peer), target['pin']):
                        raise ValueError('Incorrect OPPO TLS identity')
                    request(peer, address, path)
                    status, body = response(peer, 4096, terminal=True)
                    actual_hash = hashlib.sha256(body).hexdigest() if body else None
                    correct = status == 403 and not body
                    if expect == 'allowed':
                        correct = status == 200 and len(body) == 4096 and actual_hash == target['file_sha256']
                    row.update(status=status, response_bytes=len(body), sha256=actual_hash, expected=expect, passed=correct)
        except Exception as error:
            row.update(passed=False, error=type(error).__name__)
        finally:
            timer.cancel();timer.join()
        row['elapsed_ns']=time.monotonic_ns()-started
        if expired.is_set() or row['elapsed_ns']>5_000_000_000:row['passed']=False
        passed = passed and row['passed']
        print(json.dumps(row), file=log, flush=True)
        print(row['slot'], row.get('status', row.get('error')), row.get('response_bytes', 'unknown'), 'bytes',
              'PASS' if row['passed'] else 'FAIL')
        if interval_seconds and slot+1<count:time.sleep(interval_seconds)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expect', choices=('allowed', 'denied'), default='denied')
    parser.add_argument('--count', type=int, default=3)
    parser.add_argument('--interval-seconds',type=float,default=0)
    args = parser.parse_args()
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
            passed = run(target, *paths, log, expect=args.expect, count=args.count,interval_seconds=args.interval_seconds)
            print('Receipt:', Path(log.name).name)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
