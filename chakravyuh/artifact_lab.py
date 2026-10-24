"""Owner-controlled encrypted build/release and verified bounded execution."""

import argparse
import base64
import json
import os
import selectors
import secrets
import subprocess
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chakravyuh import artifact_store as artifacts, artifact_vault, backup_lab, backup_store as store, runtime
from chakravyuh.evidence import canonical
from chakravyuh.vault import Client


def execute(cid, package):
    """Bound both output streams in memory; never spool protected bytes to disk."""
    process = subprocess.Popen(['docker', 'start', '-ai', cid], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    selector = selectors.DefaultSelector()
    pending = memoryview(base64.b64encode(package))
    output = {'stdout': bytearray(), 'stderr': bytearray()}
    deadline = time.monotonic() + 20
    try:
        for stream, name, event in ((process.stdin, 'stdin', selectors.EVENT_WRITE),
                                   (process.stdout, 'stdout', selectors.EVENT_READ),
                                   (process.stderr, 'stderr', selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event, name)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise runtime.RuntimeFailure('artifact runtime deadline exceeded')
            for key, _ in selector.select(min(remaining, .1)):
                if key.data == 'stdin':
                    written = os.write(key.fileobj.fileno(), pending)
                    pending = pending[written:]
                    if not pending:
                        selector.unregister(key.fileobj); key.fileobj.close()
                else:
                    data = os.read(key.fileobj.fileno(), 8192)
                    if not data:
                        selector.unregister(key.fileobj); key.fileobj.close()
                    else:
                        output[key.data].extend(data)
                        if sum(map(len, output.values())) > 16384:
                            raise runtime.RuntimeFailure('artifact runtime output exceeds bound')
        return process.wait(timeout=max(.01, deadline-time.monotonic())), bytes(output['stdout']), bytes(output['stderr'])
    finally:
        selector.close()
        if process.poll() is None:
            process.kill(); process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if not stream.closed: stream.close()


def bootstrap(project):
    return backup_lab.bootstrap(project, artifacts=True)


def seed(manifest):
    """Finite synthetic protected code/config generated in memory, never Git."""
    for scope in artifacts.SCOPES:
        source = ('# synthetic protected algorithm ' + secrets.token_hex(32) + '\n'
            'READ_OWN_CODE=SOURCE_BYTES\ndef main():\n'
            ' return {"scope": CONFIGURATION["scope"], "calculated_value": '
            'sum(CONFIGURATION["inputs"]) * CONFIGURATION["factor"]}\n').encode()
        build(manifest, scope, 1, source, {'scope': scope, 'inputs': [2, 3, 5],
            'factor': secrets.randbelow(1000) + 1, 'private_tag': secrets.token_hex(32)})


def build(manifest, scope, version, source, configuration):
    """Explicit owner release; no caller-supplied build path or runtime credential."""
    if not manifest.get('artifacts_enabled') or scope not in artifacts.SCOPES:
        raise runtime.RuntimeFailure('artifact-enabled deployment required')
    with backup_lab.owner_lock(manifest):
        authorization = artifacts.policy(manifest)
        prior = authorization['releases'].get(scope)
        if type(version) is not int or version != (prior['version'] + 1 if prior else 1):
            raise runtime.RuntimeFailure('next artifact release version required')
        package = artifacts.bundle(source, configuration)
        values = {'source': source, 'configuration': canonical(configuration), 'build': package}
        client = Client(manifest, 'artifact-builder-' + scope)
        client.login('artifact-builder-' + scope)
        try:
            objects = {}
            for kind, value in values.items():
                cipher = client.require('POST', 'transit/encrypt/' + artifact_vault.key_name(scope, kind),
                    {'plaintext': base64.b64encode(value).decode()})['data']['ciphertext']
                objects[kind] = {'ciphertext': cipher, 'cipher_sha256': artifacts.digest(cipher.encode()),
                                'plain_sha256': artifacts.digest(value), 'plain_size': len(value)}
            envelope = artifacts.sign(manifest, scope, version, objects)
        finally:
            client.require('POST', 'auth/token/revoke-self')
        state = Path(manifest['state_dir'])
        path = state / 'artifacts.json'
        if path.exists():
            catalog = json.loads(store.private(path).read_text())
            pin = store.private(artifacts.custody(manifest) / 'signing.pub').read_bytes()
            if set(catalog) != {'schema', 'releases'} or catalog['schema'] != 'artifact-catalog-v1':
                raise runtime.RuntimeFailure('invalid existing artifact catalog')
            for old_scope, old in catalog['releases'].items():
                if artifacts.verify(old, pin, authorization)['scope'] != old_scope:
                    raise runtime.RuntimeFailure('artifact catalog scope mismatch')
        else:
            catalog = {'schema': 'artifact-catalog-v1', 'releases': {}}
        catalog['releases'][scope] = envelope
        # A crash between catalog and external authorization updates fails closed:
        # the new release cannot execute until the owner resolves the mismatch.
        if path.exists(): store.replace_private(path, canonical(catalog))
        else: store.write(path, catalog)
        authorization['releases'][scope] = {'version': version, 'digest': artifacts.digest(canonical(envelope))}
        store.replace_private(artifacts.custody(manifest) / 'allowed.json', canonical(authorization))
        return envelope


def verified_build(manifest, envelope):
    pin = store.private(artifacts.custody(manifest) / 'signing.pub').read_bytes()
    value = artifacts.verify(envelope, pin, artifacts.policy(manifest))
    client = Client(manifest, 'artifact-deployer-' + value['scope'])
    client.login('artifact-deployer-' + value['scope'])
    try:
        plain = {kind: artifacts.plaintext(client, value['scope'], kind, value['objects'][kind])
                 for kind in artifacts.KINDS}
    finally:
        client.require('POST', 'auth/token/revoke-self')
    package = plain['build']
    source, config = artifacts.unpack(package)
    if source != plain['source'] or config != plain['configuration']:
        raise runtime.RuntimeFailure('build/source provenance mismatch')
    return value, package


def launch(manifest, envelope):
    """Verify before container creation; runtime receives no Vault/signing identity."""
    with backup_lab.owner_lock(manifest):
        correlation = uuid.uuid4().hex
        cid = None
        try:
            value, package = verified_build(manifest, envelope)
            store.audit(manifest, 'artifact_launch_authorized', correlation)
            cid = runtime.run('docker', 'create', '-i', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges:true', '--user', f"{os.getuid()}:{os.getgid()}",
                '--pids-limit', '16', '--memory', '64m', '--memory-swap', '64m', '--cpus', '0.5',
                '--ulimit', 'core=0:0', '--log-driver', 'none', '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
                '--label', 'io.chakravyuh.instance=' + manifest['instance'],
                '--label', 'io.chakravyuh.component=artifact-runtime',
                '--mount', f'type=bind,src={runtime.ROOT / "runtime/artifact_loader.py"},dst=/loader.py,readonly',
                artifacts.IMAGE, 'python', '-B', '-I', '/loader.py')
            info = runtime.ensure_owned(manifest, cid)
            exit_code, stdout, stderr = execute(cid, package)
            final = runtime.ensure_owned(manifest, cid)
            if (exit_code or final['State']['Running'] or final['State']['ExitCode'] != 0
                    or final['State'].get('OOMKilled') or stderr):
                raise runtime.RuntimeFailure('artifact execution failed')
            result = json.loads(stdout)
            if (not isinstance(result, dict) or set(result) != {'result', 'source_sha256', 'runtime_can_read_own_code',
                'core_dump_limit', 'swap_max'} or result['source_sha256'] != value['objects']['source']['plain_sha256']):
                raise runtime.RuntimeFailure('artifact runtime result invalid')
            receipt = {'schema': 'verified-artifact-launch-v1', 'correlation': correlation,
                'scope': value['scope'], 'version': value['version'], 'artifact_digest': artifacts.digest(canonical(envelope)),
                'container_id': cid, 'image_id': info['Image'], 'exit_code': final['State']['ExitCode'],
                'output_sha256': artifacts.digest(stdout), 'inspection_sha256': artifacts.digest(canonical(final)),
                'independent_storage': 'NOT TESTED'}
            key = Ed25519PrivateKey.from_private_bytes(store.private(store.roots(manifest['project'])[1] / 'signing.key').read_bytes())
            signed = {'value': receipt, 'signature': key.sign(b'CHAKRAVYUH-ARTIFACT-RECEIPT-v1\0' + canonical(receipt)).hex()}
            store.write(Path(manifest['state_dir']) / ('artifact-launch-' + correlation + '.json'), signed)
            audit = store.audit(manifest, 'artifact_launch_completed', correlation)
            return {'receipt': signed, 'audit': audit, 'result': result,
                'runtime': {'container_id': cid, 'image_id': info['Image'], 'network': info['HostConfig']['NetworkMode'],
                    'read_only': info['HostConfig']['ReadonlyRootfs'], 'cap_drop': info['HostConfig']['CapDrop'],
                    'security_opt': info['HostConfig']['SecurityOpt'], 'memory': info['HostConfig']['Memory'],
                    'memory_swap': info['HostConfig']['MemorySwap'], 'pids_limit': info['HostConfig']['PidsLimit'],
                    'log_driver': info['HostConfig']['LogConfig']['Type'],
                    'user': info['Config']['User'], 'mounts': info['Mounts'],
                    'environment': info['Config']['Env'], 'exit_code': final['State']['ExitCode']}}
        except Exception:
            # Rejection evidence is closed-schema and never contains the input,
            # exception text, source, decrypted configuration or credentials.
            store.audit(manifest, 'artifact_launch_rejected', correlation)
            raise
        finally:
            if cid:
                runtime.ensure_owned(manifest, cid)
                runtime.run('docker', 'rm', '-f', cid)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('bootstrap', 'prepare', 'seed', 'launch'))
    parser.add_argument('--project', default='chakravyuh-artifacts')
    parser.add_argument('--scope', choices=artifacts.SCOPES, default='a')
    args = parser.parse_args()
    try:
        manifest = bootstrap(args.project) if args.command == 'bootstrap' else runtime.load_manifest(args.project)
        if args.command == 'prepare': backup_lab.prepare(manifest)
        elif args.command == 'seed': seed(manifest)
        elif args.command == 'launch':
            catalog = artifacts.verify_catalog(store.private(Path(manifest['state_dir']) / 'artifacts.json').read_bytes(), manifest)
            launch(manifest, catalog['releases'][args.scope])
        print(json.dumps({'command': args.command, 'product_acceptance': 'NOT TESTED'}))
    except Exception:
        print('{"component_result":"FAIL","error":"artifact operation failed; inspect private state","product_acceptance":"NOT TESTED"}')
        raise SystemExit(1)
