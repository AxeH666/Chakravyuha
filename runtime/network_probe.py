"""Bounded synthetic socket test fixture; never a security enforcement control."""

import argparse
import hashlib
import json
import socket
import struct
import threading
import time
from pathlib import Path

OBSERVATIONS = Path('/tmp/network-observations.jsonl')
LOCK = threading.Lock()


def record(protocol, address, port, data):
    with LOCK:
        if not OBSERVATIONS.exists() or OBSERVATIONS.stat().st_size < 1024*1024:
            with OBSERVATIONS.open('a') as stream:
                stream.write(json.dumps({'protocol': protocol, 'source': address[0], 'port': port,
                    'bytes': len(data), 'payload_sha256': hashlib.sha256(data).hexdigest()})+'\n')


def serve_one(family, kind, port):
    sock = socket.socket(family, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6: sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', port))
    if kind == socket.SOCK_STREAM: sock.listen(16)
    sock.settimeout(.5)
    deadline = time.monotonic()+900
    while time.monotonic() < deadline:
        try:
            if kind == socket.SOCK_DGRAM:
                data, address = sock.recvfrom(1024); record('udp', address, port, data); sock.sendto(data, address)
            else:
                connection, address = sock.accept()
                with connection:
                    connection.settimeout(.25)
                    try: data = connection.recv(1024)
                    except OSError: data = b''
                    record('tcp', address, port, data)
                    if data: connection.sendall(data)
        except OSError:
            pass
    sock.close()


def probe(address, port, protocol, *, echo=False, source_port=None, count=1):
    rows = []
    for _ in range(count):
        nonce = b'CHAKRA-PROBE-' + str(time.monotonic_ns()).encode()
        family = socket.AF_INET6 if ':' in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM)
        sock.settimeout(.35)
        started = time.monotonic_ns()
        try:
            if source_port: sock.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', source_port))
            sock.connect((address, port))
            if echo or protocol == 'udp':
                sock.sendall(nonce)
                accepted = sock.recv(1024) == nonce
            else: accepted = True
            rows.append({'connected': accepted, 'errno': 0, 'payload_sha256': hashlib.sha256(nonce).hexdigest()})
        except OSError as error:
            rows.append({'connected': False, 'errno': error.errno, 'payload_sha256': hashlib.sha256(nonce).hexdigest()})
        finally:
            sock.close()
        rows[-1].update(address=address, port=port, protocol=protocol,
                        elapsed_ms=(time.monotonic_ns()-started)/1e6)
    return rows


def dns(address, name, protocol='udp'):
    ident = time.monotonic_ns() % 65536
    qname = b''.join(bytes([len(part)])+part.encode('ascii') for part in name.rstrip('.').split('.'))+b'\0'
    message = struct.pack('!6H', ident, 0x100, 1, 0, 0, 0)+qname+struct.pack('!HH', 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM)
    sock.settimeout(.5)
    try:
        sock.connect((address, 53))
        if protocol == 'tcp':
            sock.sendall(struct.pack('!H', len(message))+message)
            header = sock.recv(2)
            if len(header) != 2: raise OSError('incomplete DNS TCP length')
            expected = struct.unpack('!H', header)[0]; data = b''
            while len(data) < expected:
                part = sock.recv(expected-len(data))
                if not part: raise OSError('incomplete DNS response')
                data += part
        else:
            sock.sendall(message); data = sock.recv(4096)
        values = struct.unpack('!6H', data[:12])
        if values[0] != ident: raise OSError('DNS response identity mismatch')
        return {'received': True, 'rcode': values[1] & 15, 'answers': values[3], 'errno': 0}
    except OSError as error:
        return {'received': False, 'rcode': None, 'answers': 0, 'errno': error.errno}
    finally:
        sock.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('serve', 'probe', 'dns', 'observations'))
    parser.add_argument('--address'); parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--protocol', choices=('tcp', 'udp'), default='tcp')
    parser.add_argument('--echo', action='store_true'); parser.add_argument('--count', type=int, default=1)
    parser.add_argument('--source-port', type=int); parser.add_argument('--name')
    args = parser.parse_args()
    if args.command == 'serve':
        threads = []
        for family in (socket.AF_INET, socket.AF_INET6):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                for port in (53, 443, 8080, 8200, 8443, 5432):
                    thread = threading.Thread(target=serve_one, args=(family, kind, port)); thread.start(); threads.append(thread)
        for thread in threads: thread.join()
    elif args.command == 'probe':
        if not 1 <= args.count <= 100: raise ValueError('bounded probe count required')
        print(json.dumps(probe(args.address, args.port, args.protocol, echo=args.echo,
                               source_port=args.source_port, count=args.count)))
    elif args.command == 'dns': print(json.dumps(dns(args.address, args.name, args.protocol)))
    else:
        print('['+','.join(OBSERVATIONS.read_text().splitlines())+']' if OBSERVATIONS.exists() else '[]')
