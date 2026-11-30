"""Verify one foreground OPPO hardware proof. No enrollment or file access is issued."""

import argparse
import base64
import getpass
import hmac
import http.client
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

DOMAIN = b"CHAKRAVYUH-ANDROID-HARDWARE-PREFLIGHT-v1\0"
PACKAGE = "org.chakravyuh.compat"
MINIMUM_VERSION = 3
MAX_PROOF = 90_000


def fetch(address, pin, token, nonce):
    # This transport also runs with native Windows Python, without third-party modules.
    if __package__:
        from .android_wifi_check import connect, fingerprint, private_address
    else:
        from android_wifi_check import connect, fingerprint, private_address

    address = private_address(address)
    if not (re.fullmatch("[0-9a-f]{64}", pin) and re.fullmatch("[0-9a-f]{64}", nonce)
            and re.fullmatch("[0-9a-f]{32}", token)):
        raise ValueError("Invalid hardware check input")
    with connect(address) as peer:
        if not hmac.compare_digest(fingerprint(peer), pin):
            raise ValueError("OPPO TLS certificate mismatch")
        peer.settimeout(25)
        peer.sendall((f"GET /identity/{nonce} HTTP/1.1\r\nHost: {address}\r\n"
                      f"Authorization: Bearer {token}\r\nConnection: close\r\n\r\n").encode("ascii"))
        response = http.client.HTTPResponse(peer)
        response.begin()
        if response.status != 200:
            raise ValueError(f"OPPO refused hardware proof (HTTP {response.status})")
        body = response.read(MAX_PROOF + 1)
        if len(body) > MAX_PROOF:
            raise ValueError("OPPO proof exceeds limit")
        return body


def windows_fetch(python, address, pin, token, nonce):
    # Only the executable path is configured. Pairing material uses private process pipes.
    script = Path(__file__).resolve()
    win_path = subprocess.check_output(["wslpath", "-w", str(script)], text=True).strip()
    result = subprocess.run([python, win_path, "--transport"], timeout=35, capture_output=True,
                            input=json.dumps([address, pin, token, nonce]).encode("ascii"))
    if result.returncode:
        # The transport reports only its bounded error classification.
        raise ValueError(result.stderr.decode("ascii", "replace")[:200].strip() or "Windows transport unavailable")
    if len(result.stdout) > MAX_PROOF:
        raise ValueError("OPPO proof exceeds limit")
    return result.stdout


def validate(proof, nonce, pin, signer, verifier, now_ns):
    from chakravyuh.adapters.android_admission import key_bytes, require_signature
    from hashlib import sha256

    data = json.loads(proof)
    if not isinstance(data, dict) or set(data) != {"chain", "signature"}:
        raise ValueError("Invalid proof envelope")
    chain = data["chain"]
    if not isinstance(chain, list) or not 2 <= len(chain) <= 8:
        raise ValueError("Invalid proof chain")
    chain = [base64.b64decode(cert, validate=True) for cert in chain]
    binding = {"package": PACKAGE, "signer_sha256": signer, "minimum_app_version": MINIMUM_VERSION}
    key = verifier.verify(chain, nonce, binding, now_ns)
    require_signature(key, DOMAIN, {"nonce": nonce, "tls_sha256": pin},
                      base64.b64decode(data["signature"], validate=True))
    return sha256(key_bytes(key)).hexdigest()


def main():
    from chakravyuh.adapters.android_admission import GoogleAttestation
    from chakravyuh.authority_clock import DeadlineEpoch

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True)
    parser.add_argument("--tls-pin", required=True)
    parser.add_argument("--apk-signer", required=True)
    parser.add_argument("--verifier", required=True, type=Path)
    parser.add_argument("--windows-python", type=Path)
    parser.add_argument("--code-stdin", action="store_true",
                        help="Read the pairing code from a local operator prompt through a pipe")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{64}", args.apk_signer):
        raise ValueError("Expected the independently checked APK signer SHA-256")
    verifier = GoogleAttestation(args.verifier)
    if args.code_stdin:
        if sys.stdin.isatty():
            raise ValueError("Private pipe required")
        token = sys.stdin.readline(34).strip()
    else:
        token = getpass.getpass("Enter the fresh private code from the oppo (hidden): ").strip()
    nonce = secrets.token_hex(32)
    clock = DeadlineEpoch()
    try:
        epoch = clock.challenge()
        until = time.time_ns() + 120_000_000_000
        if args.windows_python:
            proof = windows_fetch(args.windows_python, args.address, args.tls_pin, token, nonce)
        else:
            proof = fetch(args.address, args.tls_pin, token, nonce)
        clock.check(epoch, until)
        identity = validate(proof, nonce, args.tls_pin, args.apk_signer, verifier, time.time_ns())
        clock.check(epoch, until)
    finally:
        clock.close()
    print(json.dumps({"hardware_proof": "verified", "proof_key_sha256": identity, "package": PACKAGE,
                      "signer_sha256": args.apk_signer, "minimum_version": MINIMUM_VERSION,
                      "enrollment_issued": False}))


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--transport"]:
            sys.stdout.buffer.write(fetch(*json.loads(sys.stdin.buffer.read(1024))))
        else:
            main()
    except Exception as exc:
        # A parser, network layer or verifier can surface untrusted strings. Never
        # echo response data, certificate chains or pairing material on failure.
        message = str(exc)
        if re.fullmatch(r"OPPO refused hardware proof \(HTTP [0-9]{3}\)|OPPO TLS certificate mismatch", message):
            sys.exit(message)
        sys.exit(f"Hardware proof unavailable ({type(exc).__name__}); no enrollment issued.")
