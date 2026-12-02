"""Native Windows TLS transport for one enrolled OPPO fixture. Parent uses private pipes."""

import base64
import hashlib
import hmac
import http.client
import json
import re
import socket
import ssl
import sys

if __package__:
    from .android_wifi_check import private_address
else:
    from android_wifi_check import private_address


def emit(**values):
    print(json.dumps(values), flush=True)


def response(peer, maximum, *, terminal=False):
    reply = http.client.HTTPResponse(peer)
    reply.begin()
    lengths = reply.headers.get_all("Content-Length", [])
    if (len(lengths) != 1 or not re.fullmatch("[0-9]{1,5}", lengths[0])
            or reply.headers.get("Transfer-Encoding") is not None or int(lengths[0]) > maximum):
        raise ValueError("Invalid fixture response framing")
    length = int(lengths[0])
    if terminal:
        # Count to actual TLS EOF, including any bytes after a declared empty body.
        body = reply.fp.read(maximum + 1)
    else:
        body = reply.read()
    if len(body) != length:
        raise ValueError("Measured actual bytes differ from Content-Length")
    return reply.status, body


def request(peer, address, path, authorization=None, grant=None):
    header = "" if authorization is None else f"Authorization: Chakra {authorization}\r\n"
    if grant is not None:
        if not re.fullmatch('[a-f0-9]{64}', grant):
            raise ValueError('Finite file grant reference required')
        header += f'X-Chakra-Grant: {grant}\r\n'
    peer.sendall(f"GET {path} HTTP/1.1\r\nHost: {address}\r\n{header}\r\n".encode("ascii"))


def main():
    config = json.loads(sys.stdin.buffer.readline(4096))
    address = private_address(config["address"])
    pin = config["pin"]
    action = config["action"]
    path = config["path"]
    allowed = {"status": "/demo-status", "enroll": "/demo-enrollment/[a-f0-9]{64}", "read": "/probe/[a-f0-9]{32}", "policy-read": "/probe/[a-f0-9]{32}"}
    if not re.fullmatch(allowed[action], path):
        raise ValueError("Unknown operation")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(config["cert"], config["key"])
    with socket.create_connection((address, 45443), timeout=2) as raw, tls.wrap_socket(raw, server_hostname=address) as peer:
        if not hmac.compare_digest(hashlib.sha256(peer.getpeercert(True)).hexdigest(), pin):
            raise ValueError("Incorrect OPPO TLS identity")
        peer.settimeout(8 if action == "enroll" else 4)
        request(peer, address, path, grant=config.get("grant"))
        if action == "policy-read":
            status, body = response(peer, 4096, terminal=True)
            emit(status=status, response_bytes=len(body), sha256=hashlib.sha256(body).hexdigest() if body else None)
        elif action == "read":
            status, challenge = response(peer, 64)
            if status != 401 or not re.fullmatch(b"[a-f0-9]{64}", challenge):
                raise ValueError("No fresh read challenge")
            emit(challenge=challenge.decode("ascii"))
            permit = sys.stdin.buffer.readline(256).decode("ascii").strip()
            if not re.fullmatch(r"[a-f0-9]{64}\.[A-Za-z0-9+/=]{8,100}", permit):
                raise ValueError("No current read authority")
            request(peer, address, path, permit)
            status, body = response(peer, 4096, terminal=True)
            emit(status=status, response_bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
        else:
            status, body = response(peer, 90000 if action == "enroll" else 1024, terminal=True)
            emit(status=status, body=base64.b64encode(body).decode("ascii"))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        emit(error=type(error).__name__)
        sys.exit(1)
