"""Pinned Windows TLS bridge for the finite handset file-authority channel."""

import hashlib
import hmac
import json
import re
import socket
import ssl
import sys

if __package__:
    from .android_wifi_check import private_address
else:
    from android_wifi_check import private_address


def handshake(peer):
    """Keep one reader for the HTTP prelude and all subsequent bounded frames."""
    reader = peer.makefile('rb')
    lines = []
    total = 0
    while True:
        line = reader.readline(1025)
        total += len(line)
        if not line or len(line) > 1024 or total > 4096:
            raise ValueError('Invalid file authority handshake')
        if line == b'\r\n':
            break
        lines.append(line)
    if (not lines or lines[0] != b'HTTP/1.1 101 Switching Protocols\r\n'
            or lines.count(b'Connection: Upgrade\r\n') != 1
            or lines.count(b'Upgrade: ChakraFilePolicy/1\r\n') != 1):
        raise ValueError('File authority channel was refused')
    identities = [line[len(b'X-Chakra-Channel: '):-2].decode('ascii') for line in lines
                  if line.startswith(b'X-Chakra-Channel: ')]
    if len(identities) != 1 or not re.fullmatch('[a-f0-9]{32}', identities[0]):
        raise ValueError('Invalid file authority channel identity')
    channel = identities[0]
    return reader, channel


def reply_frame(reply):
    if not isinstance(reply, dict) or set(reply) != {'reply'}:
        raise ValueError('Invalid bounded file authority response')
    if not isinstance(reply['reply'], str) or not re.fullmatch('[A-Za-z0-9+/=|]{8,256}', reply['reply']):
        raise ValueError('Invalid bounded file authority response')
    return reply['reply'].encode('ascii') + b'\n'


def upgrade_request(address):
    return (f'GET /file-authority HTTP/1.1\r\nHost: {private_address(address)}\r\nConnection: Upgrade\r\n'
            'Upgrade: ChakraFilePolicy/1\r\n\r\n').encode('ascii')


def main():
    config = json.loads(sys.stdin.buffer.readline(4096))
    address = private_address(config['address'])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.load_cert_chain(config['cert'], config['key'])
    with socket.create_connection((address, 45443), timeout=4) as raw:
        with context.wrap_socket(raw, server_hostname=address) as peer:
            if not hmac.compare_digest(hashlib.sha256(peer.getpeercert(True)).hexdigest(), config['pin']):
                raise ValueError('Incorrect OPPO TLS identity')
            peer.sendall(upgrade_request(address))
            reader, channel = handshake(peer)
            print(json.dumps(dict(channel=channel)), flush=True)
            while True:
                line = reader.readline(769)
                if not line.endswith(b'\n') or len(line) > 768:
                    raise ValueError('Invalid bounded file authority request')
                frame = line[:-1].decode('ascii')
                print(json.dumps(dict(frame=frame)), flush=True)
                raw_reply = sys.stdin.buffer.readline(513)
                if not raw_reply.endswith(b'\n') or len(raw_reply) > 512:
                    raise ValueError('File authority process unavailable')
                reply = json.loads(raw_reply)
                peer.sendall(reply_frame(reply))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps(dict(error=type(error).__name__)), flush=True)
        sys.exit(1)
