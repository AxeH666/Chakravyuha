"""Owned namespace firewall/DNS lifecycle, independently observed after each effect."""

import argparse
import json
import subprocess
import time
import uuid
from pathlib import Path

from chakravyuh import backup_lab, backup_store as files, business_lab, runtime, trap_lab
from chakravyuh import escape_policy as policy, escape_registry as registry
from chakravyuh.evidence import canonical

GUARD_IMAGE = 'chakravyuh-network-guard:pr12'
VERSION = 'guarded-company-v1'
CORE = '''chakra.test:53 {
    file /dns/chakra.zone chakra.test
}
.:53 {
    template ANY ANY {
        rcode REFUSED
    }
}
'''


def enable(manifest):
    if manifest.get('escape_enabled'):
        raise runtime.RuntimeFailure('network boundary already initialized')
    registry.initialize(manifest)
    state, _ = registry.paths(manifest)
    (state / 'dns').mkdir(mode=0o700)
    files.write(state / 'dns/Corefile', CORE.encode())
    files.write(state / 'dns/chakra.zone', zone({}).encode())
    files.write(state / 'resolv.conf', b'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n')
    # The existing Python upstream listeners are IPv4. Envoy AUTO prefers
    # IPv6 DNS answers when the owned bridge gains IPv6, rather than retrying
    # IPv4 after a refused connection. Pin both matched gateways to the actual
    # listener family; forbidden IPv6 traffic is still tested and filtered.
    envoy_path = Path(manifest['state_dir']) / 'envoy.json'
    envoy = json.loads(files.private(envoy_path).read_text())
    for cluster in envoy['static_resources']['clusters']:
        if cluster.get('type') in ('STRICT_DNS', 'LOGICAL_DNS'):
            cluster['dns_lookup_family'] = 'V4_ONLY'
    files.replace_private(envoy_path, canonical(envoy))
    _, custody = files.roots(manifest['project'])
    files.write(custody / 'escape-required.json', {'network_boundary': VERSION})
    manifest['escape_enabled'] = True
    files.replace_private(Path(manifest['state_dir']) / 'manifest.json', canonical(manifest))


def bootstrap(project):
    manifest = backup_lab.bootstrap(project, artifacts=True)
    enable(manifest)
    return manifest


def zone(peers):
    text = '$ORIGIN chakra.test.\n$TTL 1\n@ IN SOA ns.chakra.test. owner.chakra.test. (1 1 1 60 1)\n@ IN NS ns.chakra.test.\n'
    for name, address in sorted(peers.items()):
        # Names/addresses are generated from finite owned runtime services.
        import ipaddress
        if name not in ('policy', 'ns', 'business-a', 'business-b', 'control', 'decoy'):
            raise runtime.RuntimeFailure('unsupported lab DNS record')
        text += f'{name} IN A {ipaddress.IPv4Address(address)}\n'
    return text


def container(manifest, service):
    cid = business_lab.compose(manifest, 'ps', '-q', service)
    if not cid:
        raise runtime.RuntimeFailure('required network service absent')
    info = runtime.ensure_owned(manifest, cid)
    if not info['State']['Running'] or info['State']['Pid'] <= 0:
        raise runtime.RuntimeFailure('required network service is not running')
    return info


def peer(manifest, service):
    info = container(manifest, service)
    network = manifest['project'] + '_evidence_ingress'
    return {'container_id': info['Id'], 'ip': info['NetworkSettings']['Networks'][network]['IPAddress']}


def guard(manifest, slot):
    if slot not in policy.SLOTS:
        raise runtime.RuntimeFailure('unsupported network target')
    info = container(manifest, 'escape-' + slot[-1])
    host, config = info['HostConfig'], info['Config']
    if (config['Labels'].get('io.chakravyuh.component') != 'escape-barrier'
            or config['Image'] != GUARD_IMAGE or config['User'] != '0:0'
            or config['Entrypoint'] != ['python', '-B', '-I', '/guard.py'] or config['Cmd'] != ['serve']
            or not host['ReadonlyRootfs'] or host['Privileged'] or host['CapDrop'] != ['ALL']
            or host['CapAdd'] not in (['NET_ADMIN'], ['CAP_NET_ADMIN']) or host['SecurityOpt'] != ['no-new-privileges:true']
            or host['NetworkMode'] != manifest['project'] + '_evidence_ingress'
            or host['PidMode'] or host['IpcMode'] != 'private' or host['UTSMode']
            or host['Devices'] or host['DeviceRequests'] or host['VolumesFrom'] or info['Mounts']
            or host['LogConfig']['Type'] != 'none' or host['RestartPolicy']['Name'] != 'no'
            or host['Memory'] != 64*1024*1024 or host['MemorySwap'] != 64*1024*1024
            or host['PidsLimit'] != 32 or host['NanoCpus'] != 250000000):
        raise runtime.RuntimeFailure('guard confinement mismatch')
    return info


def namespace(cid):
    return runtime.run('docker', 'exec', cid, 'readlink', '/proc/self/ns/net', timeout=5)


def snapshot(cid):
    return json.loads(runtime.run('docker', 'exec', cid, 'python', '-B', '-I', '/guard.py', 'snapshot', timeout=5))


def workload_digest(info):
    # Engine serializes its MountPoints map in varying list order. Preserve
    # every actual mount attribute/multiplicity while canonicalizing only that
    # unordered observation, not ordered command/configuration arguments.
    return trap_lab.runtime_digest(dict(info, Mounts=sorted(info['Mounts'], key=canonical)))


def workload_binding(manifest, slot, info):
    cid = business_lab.compose(manifest, 'ps', '-aq', slot)
    if not cid:
        return None
    app = runtime.ensure_owned(manifest, cid)
    if (app['Config']['Labels'].get('com.docker.compose.service') != slot
            or app['Config']['Labels'].get('com.docker.compose.project') != manifest['project']
            or app['HostConfig']['NetworkMode'] != 'container:' + info['Id']
            or (app['State']['Running'] and namespace(app['Id']) != namespace(info['Id']))):
        raise runtime.RuntimeFailure('guard does not own the current workload namespace')
    return {'container_id': app['Id'], 'image_id': app['Image'],
            'runtime_sha256': workload_digest(app), 'running': app['State']['Running']}


def install(cid, mode, policy_ip=None, dns_ip=None):
    # The fixed table already exists from default-deny startup. Delete + add
    # occurs in ONE nft transaction, never a flush/allow interval.
    text = policy.rules(mode, policy_ip, dns_ip)
    process = subprocess.run(['docker', 'exec', '-i', cid, 'nft', '-f', '-'],
        input=('delete table inet chakra_escape\n' + text).encode(), capture_output=True, timeout=5)
    if process.returncode:
        raise runtime.RuntimeFailure('native network transaction failed')
    observed = snapshot(cid)
    if policy.normalized(policy.expected(mode, policy_ip, dns_ip)) != policy.normalized(observed):
        raise runtime.RuntimeFailure('native transaction readback mismatch')
    return observed


def apply(manifest, slot, mode, expected_id, *, expected_workload_id=None):
    with registry.locked(manifest):
        return _apply(manifest, slot, mode, expected_id, expected_workload_id=expected_workload_id)


def _apply(manifest, slot, mode, expected_id, *, expected_workload_id=None):
    registry.latest(manifest, slot)  # Also refuses a partially recorded operation.
    info = guard(manifest, slot)
    if info['Id'] != expected_id:
        raise runtime.RuntimeFailure('stale guard identity')
    workload = workload_binding(manifest, slot, info)
    if expected_workload_id is not None and (mode != 'quarantine' or not workload or not workload['running']
            or workload['container_id'] != expected_workload_id):
        raise runtime.RuntimeFailure('exact running workload required for optional stop fallback')
    if mode == 'quarantine' and expected_workload_id is None and runtime.run(
            'docker', 'exec', info['Id'], 'ss', '-H', '-tn', 'state', 'established', timeout=5):
        raise runtime.RuntimeFailure('live sockets require explicit exact-workload stop fallback authorization')
    peers = {name: peer(manifest, name) for name in ('policy', 'lab-dns')}
    text = policy.rules(mode, peers['policy']['ip'], peers['lab-dns']['ip'])
    binding = {'slot': slot, 'mode': mode, 'container_id': info['Id'], 'image_id': info['Image'],
        'runtime_sha256': trap_lab.runtime_digest(info), 'namespace': namespace(info['Id']),
        'peers': peers, 'rules_sha256': registry.digest(text.encode()), 'native_sha256': registry.ZERO,
        'workload': workload, 'stop_authorized': expected_workload_id is not None, 'teardown': 'pending'}
    correlation = uuid.uuid4().hex
    registry.append(manifest, 'authorized', binding, correlation)
    completed = False
    try:
        native = install(info['Id'], mode, peers['policy']['ip'], peers['lab-dns']['ip'])
        teardown = 'not-requested'; expected_workload = workload
        if mode == 'quarantine':
            before = runtime.run('docker', 'exec', info['Id'], 'ss', '-H', '-tn', 'state', 'established', timeout=5)
            runtime.run('docker', 'exec', info['Id'], 'ss', '-K', '-t', 'state', 'established', timeout=5)
            remaining = runtime.run('docker', 'exec', info['Id'], 'ss', '-H', '-tn', 'state', 'established', timeout=5)
            teardown = 'kernel-destroy' if before else 'no-established-sockets'
            if remaining:
                # WSL's kernel may silently skip SOCK_DESTROY. No extra host
                # privilege or pretend closure: stop only an explicitly named,
                # pre-bound owned workload, after networking is quarantined.
                if not binding['stop_authorized'] or workload_binding(manifest, slot, info) != workload:
                    raise runtime.RuntimeFailure('socket teardown requires exact workload stop authorization')
                runtime.run('docker', 'stop', '--time', '1', expected_workload_id, timeout=10)
                stopped = runtime.ensure_owned(manifest, expected_workload_id)
                if stopped['State']['Running'] or stopped['State']['Pid'] != 0 or stopped['State']['Status'] != 'exited':
                    raise runtime.RuntimeFailure('quarantined workload stop unverified')
                expected_workload = dict(workload, running=False); teardown = 'workload-stopped'
                if runtime.run('docker', 'exec', info['Id'], 'ss', '-H', '-tn', 'state', 'established', timeout=5):
                    raise runtime.RuntimeFailure('namespace TCP teardown unverified after workload stop')
        final = guard(manifest, slot)
        if (final['Id'] != info['Id'] or namespace(final['Id']) != binding['namespace']
                or trap_lab.runtime_digest(final) != binding['runtime_sha256']
                or workload_binding(manifest, slot, final) != expected_workload
                or {name: peer(manifest, name) for name in peers} != peers):
            raise runtime.RuntimeFailure('network identity changed during operation')
        binding = dict(binding, native_sha256=policy.digest(native), teardown=teardown)
        receipt = registry.append(manifest, 'verified', binding, correlation)
        completed = True
        return {'receipt': receipt, 'native': native,
                'outcome': 'NAMESPACE_FENCED' if mode == 'quarantine' else 'ALLOWLIST_VERIFIED',
                'agent_decapitation': 'NOT TESTED'}
    finally:
        if not completed:
            # Best effort enforcement after a failed observation is NOT a
            # success receipt. Missing journal/checkpoint stays explicitly blocked.
            install(info['Id'], 'quarantine')


def require(manifest, *, workloads=False):
    if runtime.load_manifest(manifest['project']) != manifest:
        raise runtime.RuntimeFailure('network manifest changed')
    if not manifest.get('escape_enabled'):
        _, custody = files.roots(manifest['project'])
        if (custody / 'escape-required.json').exists():
            raise runtime.RuntimeFailure('required network boundary cannot be disabled')
        return
    with registry.locked(manifest):
        for slot in policy.SLOTS:
            row = registry.latest(manifest, slot)
            if not row or row['binding']['mode'] != 'active':
                raise runtime.RuntimeFailure('verified active boundary required before application startup')
            binding = row['binding']; info = guard(manifest, slot)
            peers = {name: peer(manifest, name) for name in ('policy', 'lab-dns')}
            if (info['Id'] != binding['container_id'] or info['Image'] != binding['image_id']
                    or trap_lab.runtime_digest(info) != binding['runtime_sha256']
                    or namespace(info['Id']) != binding['namespace'] or peers != binding['peers']
                    or registry.digest(policy.rules('active', peers['policy']['ip'], peers['lab-dns']['ip']).encode()) != binding['rules_sha256']
                    or policy.digest(policy.expected('active', peers['policy']['ip'], peers['lab-dns']['ip'])) != binding['native_sha256']
                    or policy.digest(snapshot(info['Id'])) != binding['native_sha256']):
                raise runtime.RuntimeFailure('active boundary drift detected')
            existing = business_lab.compose(manifest, 'ps', '-aq', slot)
            if existing or workloads:
                app = container(manifest, slot) if workloads else runtime.ensure_owned(manifest, existing)
                if (app['HostConfig']['NetworkMode'] != 'container:' + info['Id']
                        or (app['State']['Running'] and namespace(app['Id']) != binding['namespace']) or app['HostConfig']['CapAdd']
                        or app['HostConfig']['CapDrop'] != ['ALL'] or app['Config']['User'] != f"{manifest['uid']}:{manifest['gid']}"):
                    raise runtime.RuntimeFailure('workload escaped guarded namespace')


def start(manifest, *, maintenance_resume=False):
    registry.paths(manifest)  # Validate owner and exact manifest before effects.
    if not manifest.get('escape_enabled'):
        raise runtime.RuntimeFailure('initialize required network boundary first')
    if (Path(manifest['state_dir']) / 'backup-maintenance.json').exists() and not maintenance_resume:
        raise runtime.RuntimeFailure('explicit audited backup resume required')
    runtime.preflight(); runtime.ensure_project_owned(manifest)
    business_lab.validate_bindings(manifest)
    # Reconfiguration is a maintenance operation. No live workload is allowed
    # while discovering/rebinding namespace peers or DNS.
    for slot in policy.SLOTS:
        cid = business_lab.compose(manifest, 'ps', '-aq', slot)
        if cid and runtime.ensure_owned(manifest, cid)['State']['Running']:
            raise runtime.RuntimeFailure('stop protected workloads before network reconfiguration')
    for slot in policy.SLOTS:
        cid = business_lab.compose(manifest, 'ps', '-aq', slot)
        if cid:
            runtime.ensure_owned(manifest, cid); runtime.run('docker', 'rm', cid)
    config = json.loads(business_lab.compose(manifest, 'config', '--format', 'json'))
    services = [name for name, value in config['services'].items()
                if name not in policy.SLOTS and not value.get('profiles')]
    business_lab.build(manifest)
    business_lab.compose(manifest, 'up', '-d', '--no-build', *services)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            for slot in policy.SLOTS:
                info = guard(manifest, slot)
                runtime.run('docker', 'exec', info['Id'], 'python', '/guard.py', 'check')
            break
        except runtime.RuntimeFailure:
            time.sleep(.1)
    else:
        raise runtime.RuntimeFailure('default-deny guards not ready')
    peers = {name: peer(manifest, name) for name in ('policy', 'lab-dns')}
    state, _ = registry.paths(manifest)
    entries = {'policy': peers['policy']['ip'], 'ns': peers['lab-dns']['ip'],
        'business-a': peer(manifest, 'escape-a')['ip'], 'business-b': peer(manifest, 'escape-b')['ip'],
        'control': peer(manifest, 'authorizer')['ip']}
    # Decoy has no route/listener yet; authoritative NXDOMAIN is intentional.
    files.replace_private(state / 'dns/chakra.zone', zone(entries).encode())
    # The directory is mounted; restart immediately loads the new authoritative
    # zone without waiting for a reload or logging untrusted query text.
    dns = container(manifest, 'lab-dns'); runtime.run('docker', 'restart', dns['Id'])
    # Individual file bind must retain its inode while existing stopped apps
    # hold it. Write privately before exposing any application.
    files.private(state / 'resolv.conf').write_text('nameserver ' + peers['lab-dns']['ip']
        + '\nsearch chakra.test\noptions timeout:1 attempts:1 ndots:1\n')
    for slot in policy.SLOTS:
        apply(manifest, slot, 'active', guard(manifest, slot)['Id'])
    business_lab.start(manifest)
    backup_lab.configure_reader(manifest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('bootstrap', 'prepare', 'up', 'down', 'quarantine', 'inspect'))
    parser.add_argument('--project', default='chakravyuh-escape')
    parser.add_argument('--slot', choices=policy.SLOTS, default='business-a')
    parser.add_argument('--expected-id')
    parser.add_argument('--expected-workload-id', help='explicit optional stop fallback for this exact owned workload')
    args = parser.parse_args()
    try:
        manifest = bootstrap(args.project) if args.command == 'bootstrap' else runtime.load_manifest(args.project)
        result = {'project': manifest['project']}
        if args.command == 'prepare': backup_lab.prepare(manifest)
        elif args.command == 'up': start(manifest)
        elif args.command == 'down': business_lab.stop(manifest)
        elif args.command == 'inspect': require(manifest, workloads=True)
        elif args.command == 'quarantine': result = apply(manifest, args.slot, 'quarantine', args.expected_id,
            expected_workload_id=args.expected_workload_id)
        print(json.dumps(dict(result, product_acceptance='NOT TESTED')))
    except Exception:
        print('{"component_result":"FAIL","error":"network operation unverified; inspect private state"}')
        raise SystemExit(1)
