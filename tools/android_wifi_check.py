"""Run from the laptop on the same private Wi-Fi as the foreground compatibility app."""

import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
import time


def private_address(value):
    addr = ipaddress.IPv4Address(value)
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if not any(addr in ipaddress.IPv4Network(net) for net in networks):
        raise ValueError("The phone address must be on private IPv4 Wi-Fi.")
    return str(addr)


def connect(address, port=45443):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # The owner authenticates this dedicated self-signed leaf using the phone display.
    # No application data may be sent before its exact SHA-256 matches the approved pin.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((address, port), timeout=4)
    try:
        return context.wrap_socket(raw, server_hostname=address)
    except BaseException:
        raw.close()
        raise


def fingerprint(peer):
    return hashlib.sha256(peer.getpeercert(binary_form=True)).hexdigest()


def request(address, port, pin, token, nonce):
    with connect(address, port) as peer:
        if not hmac.compare_digest(fingerprint(peer), pin):
            raise ValueError("Phone certificate changed. No request sent.")
        path = "/probe/" + nonce
        header = f"GET {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        peer.sendall(header.encode("ascii"))
        response = http.client.HTTPResponse(peer)
        response.begin()
        body = response.read(257)
        if len(body) > 256:
            raise ValueError("Unexpectedly large response.")
        return response.status, body


def run(address, pin, token, port=45443):
    passed = True
    nonce = secrets.token_hex(16)
    cases = [("wrong code", secrets.token_hex(16), nonce, 403)]
    cases.extend(("fresh challenge", token, secrets.token_hex(16), 200) for _ in range(3))
    cases.append(("duplicate challenge", token, cases[-1][2], 409))
    for index, (case, credential, challenge, expected) in enumerate(cases, 1):
        start = time.monotonic()
        try:
            status, body = request(address, port, pin, credential, challenge)
            correct = status == expected and (json.loads(body) == {"challenge": challenge} if expected == 200 else body == b"")
            result = {"status": status, "response_bytes": len(body)}
        except (ValueError, OSError, http.client.HTTPException) as error:
            correct = False
            result = {"error": type(error).__name__}
        passed &= correct
        print(json.dumps({"slot": index, "case": case, "passed": correct, **result,
                          "elapsed_ms": round(1000 * (time.monotonic() - start), 1)}), flush=True)
    return passed


def main():
    address = private_address(input("Private Wi-Fi address shown on Android: ").strip())
    with connect(address) as peer:
        pin = fingerprint(peer)
    print("Laptop observed this TLS certificate SHA-256:", pin)
    if input("Compare all digits with the Android screen. If identical, type MATCH: ").strip() != "MATCH":
        raise ValueError("Certificate was not approved.")
    token = getpass.getpass("Private laptop code from Android (input hidden): ").strip()
    if not re.fullmatch(r"[a-f0-9]{32}", token):
        raise ValueError("Expected the 32 lowercase hexadecimal characters shown on the phone.")
    return 0 if run(address, pin, token) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, EOFError, KeyboardInterrupt) as error:
        sys.exit(f"Compatibility check stopped: {error}")
