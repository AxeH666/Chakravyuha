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


def iphone_preflight(address, pin, port=45443):
    """Measure the public OPPO lookup and paired empty refusal using fresh TLS connections."""
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("Expected the full independently verified OPPO certificate SHA-256.")
    aliases = set()
    passed = True
    for slot in range(1, 4):
        for lookup in (True, False):
            path = ("/api/localsend/v2/info?fingerprint=" if lookup else "/probe/") + secrets.token_hex(16)
            result = {"slot": slot, "case": "public lookup" if lookup else "unauthenticated probe"}
            try:
                with connect(address, port) as peer:
                    if not hmac.compare_digest(fingerprint(peer), pin):
                        raise ValueError("Certificate mismatch")
                    peer.sendall(f"GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n".encode("ascii"))
                    response = http.client.HTTPResponse(peer)
                    response.begin()
                    # The fixed app replies once and closes. Measure through EOF,
                    # even if the declared content length is zero or incorrect.
                    length = response.headers.get_all("Content-Length", [])
                    if (len(length) != 1 or not re.fullmatch(r"[0-9]{1,4}", length[0])
                            or response.headers.get("Transfer-Encoding") is not None):
                        raise ValueError("Unexpected response framing")
                    body = response.fp.read(4097)
                    result.update(status=response.status, response_bytes=len(body),
                                  sha256=hashlib.sha256(body).hexdigest())
                    if len(body) > 4096 or int(length[0]) != len(body):
                        raise ValueError("Response length mismatch")
                    if lookup:
                        data = json.loads(body)
                        alias = data["alias"]
                        if (response.status != 200 or data["fingerprint"] != pin
                                or not re.fullmatch("Chakra-[0-9a-f]{10}", alias) or alias in aliases):
                            raise ValueError("Unexpected public lookup result")
                        aliases.add(alias)
                        result["alias"] = alias
                    elif response.status != 403 or body:
                        raise ValueError("Expected an empty refusal")
                result["passed"] = True
            except (KeyError, TypeError, ValueError, OSError, http.client.HTTPException) as error:
                result.update(passed=False, error=type(error).__name__)
                passed = False
            print(json.dumps(result), flush=True)
    return passed


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--iphone":
        return 0 if iphone_preflight(private_address(sys.argv[2]), sys.argv[3]) else 1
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
