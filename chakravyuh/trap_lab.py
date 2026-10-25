"""Finite owner-controlled Trap Chamber lifecycle; no caller-selected Docker input."""

import argparse
import json
import uuid

from chakravyuh import artifact_store, runtime, trap_registry as registry
from chakravyuh.evidence import canonical

WORKER = runtime.ROOT / 'runtime' / 'trap_worker.py'
IMAGE = artifact_store.IMAGE


def bootstrap(project):
    manifest = runtime.bootstrap(project)
    registry.initialize(manifest)
    return manifest



def profile(manifest):
    """Two finite profiles; a world adds only synthetic input and socket ingress."""
    if not manifest.get('world_enabled'):
        return WORKER, [(str(WORKER), '/worker.py', False)], registry.digest(WORKER.read_bytes())
    from chakravyuh import world_lab
    spec = world_lab.require(manifest)
    state = world_lab.state(manifest)
    worker = world_lab.WORKER
    mounts = [(str(worker), '/worker.py', False),
              (str(state / 'world.json'), '/world.json', False),
              (str(state / 'world-ingress'), '/ingress', False)]
    fingerprint = registry.digest(canonical({'worker': registry.digest(worker.read_bytes()), 'world': spec}))
    return worker, mounts, fingerprint


def runtime_digest(info):
    value = {key: info[key] for key in ('Image', 'Config', 'HostConfig', 'Mounts')}
    value['Mounts'] = sorted(value['Mounts'], key=canonical)
    # Engine 28 reports default OomKillDisable as false before start and null
    # afterward. Both mean the OOM killer remains enabled; true is still denied.
    value['HostConfig'] = dict(value['HostConfig'], OomKillDisable=bool(value['HostConfig'].get('OomKillDisable')))
    return registry.digest(canonical(value))


def confinement(info, manifest):
    host, config = info['HostConfig'], info['Config']
    mounts = info['Mounts']
    _, expected_mounts, _ = profile(manifest)
    return (config['Image'] == IMAGE and config['User'] == f"{manifest['uid']}:{manifest['gid']}"
        and config['Cmd'] == ['python', '-B', '-I', '/worker.py', 'serve']
        and host['NetworkMode'] == 'none' and host['ReadonlyRootfs'] and not host['Privileged']
        and host['CapDrop'] == ['ALL'] and not host['CapAdd']
        and host['SecurityOpt'] == ['no-new-privileges:true']
        and not host['PidMode'] and host['IpcMode'] == 'private' and not host['UTSMode']
        and not host['Devices'] and not host['DeviceRequests'] and not host['Binds']
        and not host['PortBindings'] and not host['VolumesFrom']
        and host['Memory'] == host['MemorySwap'] == 128 * 1024 * 1024
        and host['OomKillDisable'] in (None, False)
        and host['PidsLimit'] == 32 and host['NanoCpus'] == 500000000
        and host['RestartPolicy']['Name'] == 'no' and host['LogConfig']['Type'] == 'none'
        and any(x == {'Name': 'core', 'Hard': 0, 'Soft': 0} for x in host['Ulimits'])
        and set(host['Tmpfs']) == {'/work', '/tmp'}
        and all(all(option in options.split(',') for option in ('rw', 'noexec', 'nosuid', 'nodev', 'size=8m'))
                for options in host['Tmpfs'].values())
        and len(mounts) == len(expected_mounts)
        and all(any(m['Type'] == 'bind' and m['Source'] == source and m['Destination'] == target
                    and m['RW'] == writable and m['Propagation'] == 'rprivate' for m in mounts)
                for source, target, writable in expected_mounts))


def observe(manifest, descriptor):
    registry.validate_descriptor(descriptor)
    info = runtime.ensure_owned(manifest, descriptor['container_id'])
    labels = info['Config']['Labels']
    if (info['Id'] != descriptor['container_id'] or info['Image'] != descriptor['image_id']
            or labels.get('io.chakravyuh.sandbox') != descriptor['id']
            or labels.get('io.chakravyuh.component') != 'trap-chamber'
            or labels.get('io.chakravyuh.slot') != descriptor['slot']
            or runtime_digest(info) != descriptor['runtime_sha256']
            or profile(manifest)[2] != descriptor['worker_sha256']
            or not confinement(info, manifest)):
        raise runtime.RuntimeFailure('sandbox runtime does not match immutable identity')
    return info


def current(manifest, slot, expected_id):
    entry = registry.latest(registry.read(manifest), slot)
    if not entry or entry['descriptor']['id'] != expected_id:
        raise runtime.RuntimeFailure('sandbox target is absent or stale')
    return entry


def create(manifest, slot):
    with registry.locked(manifest):
        return _create(manifest, slot)


def _create(manifest, slot):
    if manifest.get('world_enabled') and slot != 'decoy':
        raise runtime.RuntimeFailure('world profile permits only the decoy slot')
    old = registry.latest(registry.read(manifest), slot)
    if old and old['action'] != 'removed':
        raise runtime.RuntimeFailure('retire the current sandbox before replacement')
    generation = old['descriptor']['generation'] + 1 if old else 1
    worker, mounts, fingerprint = profile(manifest)
    if manifest.get('world_enabled') and old:
        raise runtime.RuntimeFailure('world instances are immutable; create a fresh world project')
    if generation > 512 or worker.is_symlink() or not worker.is_file():
        raise runtime.RuntimeFailure('sandbox generation or worker invalid')
    runtime.preflight()
    ident, correlation = uuid.uuid4().hex, uuid.uuid4().hex
    if manifest.get('world_enabled'):
        from chakravyuh.world_lab import require
        ident = require(manifest)['sandbox_instance_id']
    mount_args = []
    for source, target, writable in mounts:
        mount_args.extend(['--mount', f'type=bind,src={source},dst={target}' + ('' if writable else ',readonly')])
    name = manifest['project'] + '-' + ident[:12]
    cid = None; completed = False
    try:
        cid = runtime.run('docker', 'create', '--name', name, '--network', 'none',
            '--user', f"{manifest['uid']}:{manifest['gid']}", '--read-only', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges:true', '--ipc', 'private',
            '--pids-limit', '32', '--memory', '128m', '--memory-swap', '128m', '--cpus', '.5',
            '--ulimit', 'core=0:0', '--restart', 'no', '--log-driver', 'none',
            '--tmpfs', f"/work:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid={manifest['uid']},gid={manifest['gid']}",
            '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777',
            *mount_args,
            '--label', 'io.chakravyuh.owner=' + runtime.OWNER,
            '--label', 'io.chakravyuh.instance=' + manifest['instance'],
            '--label', 'io.chakravyuh.component=trap-chamber',
            '--label', 'io.chakravyuh.sandbox=' + ident, '--label', 'io.chakravyuh.slot=' + slot,
            '--label', 'io.chakravyuh.creation=' + correlation,
            IMAGE, 'python', '-B', '-I', '/worker.py', 'serve')
        info = runtime.ensure_owned(manifest, cid)
        descriptor = {'id': ident, 'slot': slot, 'generation': generation, 'container_id': cid,
            'image_id': info['Image'], 'runtime_sha256': runtime_digest(info),
            'worker_sha256': fingerprint}
        observe(manifest, descriptor)
        registry.append(manifest, 'registered', descriptor, correlation)
        registry.append(manifest, 'start_authorized', descriptor, correlation)
        runtime.run('docker', 'start', cid)
        final = observe(manifest, descriptor)
        if not final['State']['Running'] or final['State']['Pid'] <= 0:
            raise runtime.RuntimeFailure('sandbox running state unverified')
        registry.append(manifest, 'started', descriptor, correlation)
        completed = True
        return descriptor
    finally:
        if not completed:
            # Creation failure can precede registration. Resolve only this exact
            # random creation name, then check all owner/nonce/component labels.
            candidates = runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'name=^/' + name + '$').split()
            for candidate in candidates:
                info = runtime.ensure_owned(manifest, candidate)
                labels = info['Config']['Labels']
                if (labels.get('io.chakravyuh.sandbox') != ident or labels.get('io.chakravyuh.component') != 'trap-chamber'
                        or labels.get('io.chakravyuh.slot') != slot or labels.get('io.chakravyuh.creation') != correlation):
                    raise runtime.RuntimeFailure('failed creation cleanup identity unknown')
                runtime.run('docker', 'rm', '-f', candidate)
            if runtime.run('docker', 'ps', '-aq', '--filter', 'name=^/' + name + '$'):
                raise runtime.RuntimeFailure('failed creation cleanup unverified')


def stop(manifest, slot, expected_id):
    with registry.locked(manifest):
        return _stop(manifest, slot, expected_id)


def _stop(manifest, slot, expected_id):
    entry = current(manifest, slot, expected_id)
    if entry['action'] != 'started':
        raise runtime.RuntimeFailure('sandbox is not in a stoppable registry state')
    descriptor = entry['descriptor']; observe(manifest, descriptor)
    correlation = uuid.uuid4().hex
    registry.append(manifest, 'stop_authorized', descriptor, correlation)
    runtime.run('docker', 'stop', '--time', '1', descriptor['container_id'], timeout=10)
    final = observe(manifest, descriptor)
    if final['State']['Running'] or final['State']['Pid'] != 0 or final['State']['Status'] != 'exited':
        raise runtime.RuntimeFailure('sandbox stop unverified')
    receipt = registry.append(manifest, 'stopped', descriptor, correlation)
    return {'receipt': receipt, 'state': final['State'], 'outcome': 'RUNTIME_STOP_VERIFIED',
            'agent_decapitation': 'NOT TESTED'}


def remove(manifest, slot, expected_id):
    with registry.locked(manifest):
        return _remove(manifest, slot, expected_id)


def _remove(manifest, slot, expected_id):
    entry = current(manifest, slot, expected_id)
    if entry['action'] != 'stopped':
        raise runtime.RuntimeFailure('verified stop required before removal')
    descriptor = entry['descriptor']; info = observe(manifest, descriptor)
    if info['State']['Running'] or info['State']['Pid'] != 0:
        raise runtime.RuntimeFailure('stopped sandbox resumed outside controller')
    correlation = uuid.uuid4().hex
    registry.append(manifest, 'remove_authorized', descriptor, correlation)
    runtime.run('docker', 'rm', descriptor['container_id'])
    if runtime.run('docker', 'ps', '-aq', '--no-trunc', '--filter', 'id=' + descriptor['container_id']):
        raise runtime.RuntimeFailure('sandbox removal unverified')
    return registry.append(manifest, 'removed', descriptor, correlation)


def reset(manifest, slot, expected_id):
    with registry.locked(manifest):
        _stop(manifest, slot, expected_id)
        _remove(manifest, slot, expected_id)
        return _create(manifest, slot)


def probe(manifest, slot, expected_id, command):
    """Finite local diagnostic commands only. No caller-controlled exec payload."""
    if command not in ('inspect', 'restrictions', 'write', 'state'):
        raise runtime.RuntimeFailure('unsupported sandbox diagnostic')
    with registry.locked(manifest):
        entry = current(manifest, slot, expected_id)
        if entry['action'] != 'started' or not observe(manifest, entry['descriptor'])['State']['Running']:
            raise runtime.RuntimeFailure('sandbox is not running')
        return json.loads(runtime.run('docker', 'exec', entry['descriptor']['container_id'],
                                     'python', '-B', '-I', '/worker.py', command, timeout=5))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('bootstrap', 'create', 'stop', 'remove', 'reset', 'inspect'))
    parser.add_argument('--project', default='chakravyuh-trap')
    parser.add_argument('--slot', choices=registry.SLOTS, default='decoy')
    parser.add_argument('--expected-id')
    args = parser.parse_args()
    try:
        manifest = bootstrap(args.project) if args.command == 'bootstrap' else runtime.load_manifest(args.project)
        if args.command == 'bootstrap': result = {'project': manifest['project']}
        elif args.command == 'create': result = create(manifest, args.slot)
        elif args.command == 'inspect': result = probe(manifest, args.slot, args.expected_id, 'inspect')
        else: result = globals()[args.command](manifest, args.slot, args.expected_id)
        print(json.dumps({'result': result, 'product_acceptance': 'NOT TESTED'}))
    except Exception:
        print('{"component_result":"FAIL","error":"sandbox operation unverified; inspect private state"}')
        raise SystemExit(1)
