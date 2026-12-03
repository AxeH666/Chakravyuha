"""Run the bounded physical demo with the exact fixture packaged into the signed APK."""

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chakravyuh.adapters.android_admission import GoogleAttestation
from chakravyuh.adapters.android_file_registration import FileRegistry, verify_registration, validate_preparation
from chakravyuh.adapters.registry import lifecycle, read_current, RegistrationDenied
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.decision_log import _private
from chakravyuh.evidence import digest
from tools.android_camera_setup import write_private
from tools.android_wifi_check import private_address

DOMAIN = b"CHAKRAVYUH-ANDROID-FILE-READ-v1\0"


def material(root, binding, *, named_client=False, policy_channel=False):
    """Produce separate reader and live-policy keys. Only public material enters the APK."""
    if policy_channel and not named_client:
        raise ValueError("Named clients required for a policy channel")
    root.mkdir(mode=0o700)
    certificates = {}
    roles = ("reader", "policy", "iphone") if named_client else ("reader", "policy")
    if policy_channel:
        roles += ("authorizer",)
    for role in roles:
        directory = root / role
        directory.mkdir(mode=0o700)
        key = ec.generate_private_key(ec.SECP256R1())
        write_private(directory / "key.pem", key.private_bytes(serialization.Encoding.PEM,
                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        if role != "policy":
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CHAKRAVYUH " + role + " file client")])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                    .not_valid_after(now + timedelta(days=2))
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
                    .sign(key, hashes.SHA256()))
            write_private(directory / "cert.pem", cert.public_bytes(serialization.Encoding.PEM))
            certificates[role] = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
        else:
            authority = key.public_key().public_bytes(serialization.Encoding.DER,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
    config = dict(binding=digest(binding), file=binding["file_sha256"], installation=binding["installation_key_sha256"],
                  tls=binding["tls_sha256"], reader=certificates["reader"],
                  authority=base64.b64encode(authority).decode())
    if policy_channel:
        config["authorizer"] = certificates["authorizer"]
    if named_client:
        config["iphone"] = certificates["iphone"]
        schema = "android-file-channel-bootstrap-v1" if policy_channel else "android-named-client-denial-v1"
        config["policy_revision"] = digest(dict(schema=schema, **config))
    write_private(root / "demo.properties", "".join(f"{k}={v}\n" for k,v in config.items()).encode("ascii"))


def read_line(proc, timeout):
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        if not sel.select(timeout):
            raise TimeoutError("Native TLS transport timed out")
    data = proc.stdout.readline(125001)
    if not data or len(data) > 125000:
        raise ValueError("Incomplete transport reply")
    msg = json.loads(data)
    if "error" in msg:
        raise OSError("Native TLS transport: " + msg["error"][:40])
    return msg


class FilePeer:
    def __init__(self, args, binding):
        self.args = args
        self.binding = binding
        default_material = args.fixture / ("file-demo-named" if args.named_client else "file-demo")
        self.material = _private(getattr(args, "material", default_material), directory=True)
        self.expected_policy = None
        if args.named_client:
            config = dict(line.split('=', 1) for line in (self.material / 'demo.properties').read_text().splitlines())
            self.expected_policy = config['policy_revision']
        self.owner = ed25519.Ed25519PublicKey.from_public_bytes(_private(args.fixture / "owner.pub").read_bytes())
        self.path = args.fixture / 'registry.sqlite'
        def native(path):
            return subprocess.check_output(['wslpath', '-w', str(path.resolve())], text=True).strip()
        self.transport = [str(args.windows_python), native(Path(__file__).with_name("android_file_wire.py"))]
        self.peer = dict(address=args.address, pin=binding["tls_sha256"],
                         cert=native(self.material / "reader/cert.pem"), key=native(self.material / "reader/key.pem"))
        self.journal = self.material / ("run-" + secrets.token_hex(6) + ".jsonl")

    def log(self, event, **fields):
        entry = dict(utc=datetime.now(timezone.utc).isoformat(), event=event, **fields)
        with open(self.journal, "a", opener=lambda path,flags: os.open(path,flags,0o600)) as out:
            print(json.dumps(entry), file=out, flush=True)
        print(json.dumps(entry), flush=True)

    @contextmanager
    def wire(self, action, path):
        proc = subprocess.Popen(self.transport, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        try:
            proc.stdin.write(json.dumps(dict(self.peer, action=action, path=path)).encode() + b'\n')
            proc.stdin.flush()
            yield proc
        finally:
            proc.stdin.close()
            proc.kill()
            proc.wait()
            proc.stdout.close()

    def get(self, action, path, *, timeout=14):
        with self.wire(action, path) as proc:
            msg = read_line(proc, timeout)
            if msg['status'] != 200:
                raise ValueError(f"OPPO returned {msg['status']}")
            return base64.b64decode(msg['body'], validate=True)

    def status(self, *, timeout=14):
        status = json.loads(self.get("status", "/demo-status",timeout=timeout))
        if status["binding"] != digest(self.binding) or not re.fullmatch("[a-f0-9]{32}", status["session"]):
            raise ValueError("OPPO demo binding mismatch")
        if self.expected_policy is not None and status.get('policy_revision') != self.expected_policy:
            raise ValueError("OPPO named-client policy mismatch")
        return status

    def enrolled(self):
        current = read_current(self.path, self.owner, self.binding["system_id"], verify=verify_registration)
        if dict(self.binding, invitation_nonce=current['value']['invitation_nonce']) != current['value']:
            raise ValueError("Unexpected active registration")
        return current

class FileRun(FilePeer):
    def __init__(self, args, binding):
        super().__init__(args, binding)
        self.authority = serialization.load_pem_private_key(_private(self.material / 'policy/key.pem').read_bytes(), None)

    def read(self):
        route = "/probe/" + secrets.token_hex(16)
        with lifecycle(self.path), self.wire("read", route) as proc:
            current = self.enrolled()
            clock = DeadlineEpoch()
            try:
                epoch = clock.challenge()
                until = time.time_ns() + 4_000_000_000
                challenge = read_line(proc, 5)['challenge']
                if not re.fullmatch('[a-f0-9]{64}', challenge):
                    raise ValueError("Bad phone challenge")
                revision = digest(current)
                text = "|".join([digest(self.binding), revision, route, challenge]).encode("ascii")
                signature = self.authority.sign(DOMAIN + text, ec.ECDSA(hashes.SHA256()))
                clock.check(epoch, until)
                proc.stdin.write(revision.encode() + b'.' + base64.b64encode(signature) + b'\n')
                proc.stdin.flush()
                result = read_line(proc, 5)
                self.log('main_laptop_file_read', **result)
                if result != dict(status=200, response_bytes=4096, sha256=self.binding["file_sha256"]):
                    raise ValueError("Actual file read did not match the witnessed commitment")
                clock.check(epoch, until)
            finally:
                clock.close()

    def run(self):
        end = time.monotonic() + self.args.wait_seconds
        while True:
            try:
                initial = self.status()
                break
            except (ValueError, OSError) as error:
                self.log('waiting_for_owner_on_oppo', reason=str(error)[:100])
                if time.monotonic() >= end:
                    raise TimeoutError("Owner-approved demo session unavailable")
                time.sleep(2)
        self.log('owner_armed_pinned_demo', **initial)
        registry = FileRegistry(self.path, self.owner)
        verifier = GoogleAttestation(self.args.verifier)
        try:
            self.enrolled()
        except RegistrationDenied:
            private = ed25519.Ed25519PrivateKey.from_private_bytes(_private(self.args.fixture / 'owner.key').read_bytes())
            receipt = registry.admit(self.binding, private, lambda nonce: self.get("enroll", "/demo-enrollment/" + nonce),
                                     verifier)
            if digest(self.enrolled()) != receipt:
                raise ValueError("Registration readback mismatch")
            self.log('registered', registration_sha256=receipt)
        else:
            nonce = secrets.token_hex(32)
            clock = DeadlineEpoch()
            try:
                epoch = clock.challenge()
                until = time.time_ns() + 120_000_000_000
                raw = self.get('enroll', '/demo-enrollment/' + nonce)
                proof = validate_preparation(raw, nonce, self.binding['tls_sha256'], self.binding['apk_signer_sha256'],
                                             verifier, time.time_ns())
                if any(proof[k] != self.binding[k] for k in ('file_bytes', 'file_sha256', 'installation_key_sha256')):
                    raise ValueError('Current installation differs from the signed registration')
                clock.check(epoch, until)
            finally:
                clock.close()
            self.log('registered_installation_reverified')
        baseline = self.status()
        if baseline['session'] != initial['session']:
            raise ValueError('Start a fresh enrollment after a session change')
        # Only the named laptop reader is permitted during the physically armed session.
        self.read()
        self.log('ready_for_iphone', instruction='Run the prepared named iPhone archive' if self.args.named_client
                 else 'Run the existing chakra.pyz on the iphone')
        end = time.monotonic() + self.args.wait_seconds
        while time.monotonic() < end:
            status = self.status()
            if status['session'] != initial['session']:
                raise ValueError("OPPO demo session changed")
            counter = 'iphone_denials' if self.args.named_client else 'anonymous_denials'
            if status[counter] >= baseline[counter] + 3:
                self.log('oppo_observed_file_denials', **status)
                self.read()
                self.log('laptop_checks_finished', iphone_external_receipt='pending owner observation')
                return
            time.sleep(1)
        raise TimeoutError("No three OPPO file denials observed")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('fixture', type=Path)
    sub = args.add_subparsers(dest='action', required=True)
    prepare = sub.add_parser('prepare')
    prepare.add_argument('--named-client', action='store_true')
    run = sub.add_parser('run')
    run.add_argument('--named-client', action='store_true')
    run.add_argument('--address', type=private_address, required=True)
    run.add_argument('--verifier', type=Path, required=True)
    run.add_argument('--windows-python', type=Path, required=True)
    run.add_argument('--wait-seconds', type=int, default=300)
    options = args.parse_args()
    root = _private(options.fixture, directory=True)
    binding = json.loads(_private(root / 'binding.json').read_bytes())
    if options.action == 'prepare':
        material(root / ("file-demo-named" if options.named_client else "file-demo"), binding, named_client=options.named_client)
    else:
        session = FileRun(options, binding)
        try:
            session.run()
        except Exception as error:
            session.log('incomplete', reason=str(error)[:120])
            raise SystemExit(1)


if __name__ == '__main__':
    main()
