"""Independent native readback process for the isolated Twenty restore fixture."""

import json
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh.adapters import docker, registry
from chakravyuh.adapters.workload import sign
from chakravyuh.attempts import AttemptLedger
from chakravyuh.backup_store import private, write
from chakravyuh.evidence import digest
from tools.qualify_twenty_ingress import check
from tools.qualify_twenty_segmented_origin import inspect_layout
from tools.twenty_guarded_recovery import DOMAIN, guarded_file_lab, prove_restored


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--issue':
        path = Path(sys.argv[2])
        check(path.name == 'readback.key', 'fixed recovery key name required')
        private(path.parent, directory=True)
        key = Ed25519PrivateKey.generate()
        write(path, key.private_bytes_raw())
        print(key.public_key().public_bytes_raw().hex())
        return
    raw = sys.stdin.buffer.read(131073)
    check(len(raw) <= 131072, 'bounded recovery verifier request required')
    request = json.loads(raw)
    directory = private(Path(request['directory']), directory=True)
    target = request['target']
    attempt = AttemptLedger('twenty-restore-verifier', source_revision=request['source_revision'],
                            source_dirty=request['source_dirty'], command='verify_twenty_recovery_native',
                            directory=directory / 'readback-attempts')
    status = 'FAIL'
    error_name = None
    try:
        owner = Ed25519PublicKey.from_public_bytes(bytes.fromhex(request['owner']))
        registration = registry.verified(request['registration'], owner)
        check(registration['system_id'] == target['deployment_id'] and registration['revision'] == 1,
              'native recovery verification registration differs')
        current = lambda: inspect_layout(target, peer='provisioner')
        state = current()
        engine = docker.Engine()
        check(state == request['state'] and all(
            docker.binding(row['kind'], engine.inspect(row['kind'], row['native_id']), registration['scope'])
            == row['binding'] for row in registration['components']), 'restored runtime no longer matches registration')
        witness_path = directory / 'readback.key'
        check(witness_path == Path(request['witness_key']), 'independent recovery key path differs')
        witness = Ed25519PrivateKey.from_private_bytes(private(witness_path).read_bytes())
        check(witness.public_key().public_bytes_raw().hex() == request['witness'], 'recovery signer differs from prebinding')
        lab = guarded_file_lab(directory, target, state, attempt, current)
        inputs = request['inputs']
        outcome = prove_restored(lab, inputs['seed'], inputs['account'], inputs['old'], inputs['old_expiry'])
        receipt = sign(outcome | {'registration_sha256': digest(request['registration']), 'snapshot': request['snapshot'],
                                  'readback_attempt': attempt.attempt_id, 'recorded_ns': time.time_ns()}, witness, DOMAIN)
        attempt.update(readback_sha256=digest(receipt), checks=lab.checks)
        status = 'PASS'
        print(json.dumps({'receipt': receipt, 'witness': witness.public_key().public_bytes_raw().hex()}))
    except Exception as error:
        error_name = type(error).__name__
        raise
    finally:
        attempt.finish(status, error_type=error_name)


if __name__ == '__main__':
    main()
