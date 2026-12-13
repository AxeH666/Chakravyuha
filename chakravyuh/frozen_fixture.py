"""Cached-image execution of owned Compose fixtures during acceptance testing."""
import hashlib
import json
import os
import re
import uuid
from decimal import Decimal
from pathlib import Path

from chakravyuh import runtime

INPUTS = 'CHAKRA_FROZEN_INPUTS'
PIN = 'CHAKRA_FROZEN_INPUTS_SHA256'


def require(condition, message):
    if not condition:
        raise runtime.RuntimeFailure('frozen fixture: ' + message)


def image_pins():
    path, expected = os.environ.get(INPUTS), os.environ.get(PIN)
    require(path and expected, 'both inventory path and digest are required')
    raw = Path(path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'inventory digest mismatch')
    pins = json.loads(raw)['image_ids']
    require(isinstance(pins, dict) and pins and all(
        re.fullmatch(r'sha256:[0-9a-f]{64}', value) for value in pins.values()), 'invalid image inventory')
    return pins


def profile(info, service, image, instance, project):
    config, host = info['Config'], info['HostConfig']
    labels = config['Labels']
    require(labels.get('io.chakravyuh.owner') == runtime.OWNER
            and labels.get('io.chakravyuh.instance') == instance
            and labels.get('com.docker.compose.project') == project, 'incorrect ownership')
    require(info['Image'] == image and config['Image'] == service['image'], 'container image mismatch')
    caps = lambda names: {value.removeprefix('CAP_') for value in names or []}
    require(not host['Privileged'] and host['ReadonlyRootfs'] == service.get('read_only', False)
            and caps(host['CapDrop']) == caps(service.get('cap_drop'))
            and caps(host['CapAdd']) == caps(service.get('cap_add'))
            and set(service.get('security_opt', [])) == set(host['SecurityOpt'] or [])
            and host['RestartPolicy']['Name'] == service.get('restart', 'no')
            and ('user' not in service or config['User'] == service['user'])
            and int(host.get('Memory') or 0) == int(service.get('mem_limit', 0))
            and (host['PidsLimit'] or 0) == service.get('pids_limit', 0)
            and host['NanoCpus'] == int(Decimal(str(service.get('cpus', 0))) * 10**9),
            'container confinement mismatch')
    require(all(p['HostIp'] == '127.0.0.1' for maps in (host['PortBindings'] or {}).values()
                for p in maps), 'non-loopback published port')
    require(host.get('PidMode') not in ('host',) and host.get('IpcMode') != 'host'
            and not host.get('Devices') and not host.get('DeviceRequests'),
            'unexpected namespace or device access')
    if 'memswap_limit' in service:
        require(host['MemorySwap'] == int(service['memswap_limit']), 'swap limit mismatch')
    expected_binds = {(v['target'], str(Path(v['source']).resolve()), not v.get('read_only', False))
                      for v in service.get('volumes', []) if v['type'] == 'bind'}
    actual_binds = {(v['Destination'], v['Source'], v['RW']) for v in info['Mounts'] if v['Type'] == 'bind'}
    require(actual_binds == expected_binds, 'bind mount mismatch')
    if service.get('network_mode') == 'none':
        require(host['NetworkMode'] == 'none', 'incorrect network namespace')


def compose_up(prefix, project, tail, pins, call):
    manifest = runtime.load_manifest(project)
    runtime.ensure_project_owned(manifest)
    config = json.loads(call(*prefix, 'config', '--format', 'json'))
    services = config['services']
    require(all(s.get('image') in pins for s in services.values()), 'undeclared service image')
    references = sorted({s['image'] for s in services.values()})
    actual = call('docker', 'image', 'inspect', '--format', '{{.Id}}', *references).splitlines()
    require(actual == [pins[ref] for ref in references], 'cached image identity mismatch')
    names = [arg for arg in tail if not arg.startswith('-')]
    require(all(arg in ('--build', '--no-build', '--no-recreate', '-d') or arg in services
                for arg in tail), 'unsupported startup option')
    expected = set(names) if names else {n for n, s in services.items() if not s.get('profiles')}
    flags = ['--no-recreate'] if '--no-recreate' in tail else []
    call(*prefix, 'create', '--pull', 'never', '--no-build', *flags, *names)

    def inspect(running):
        ids = call('docker', 'ps', '-aq', '--no-trunc', '--filter',
                   'label=com.docker.compose.project=' + project).split()
        require(ids, 'no created containers')
        found = {}
        rows = json.loads(call('docker', 'inspect', *ids))
        by_name = {v['Config']['Labels'].get('com.docker.compose.service'): v['Id'] for v in rows}
        for info in rows:
            name = info['Config']['Labels'].get('com.docker.compose.service')
            require(name in services and name not in found, 'unknown or duplicate service')
            service = services[name]
            profile(info, service, pins[service['image']], manifest['instance'], project)
            mode = service.get('network_mode', '')
            if mode.startswith('service:'):
                peer = by_name.get(mode.split(':', 1)[1])
                require(peer and info['HostConfig']['NetworkMode'] == 'container:' + peer,
                        'incorrect service network namespace')
            elif mode != 'none' and running and name in expected:
                networks = {config['networks'][n]['name'] for n in service.get('networks', {})}
                require(set(info['NetworkSettings']['Networks']) == networks, 'network attachment mismatch')
            if running and name in expected:
                require(info['State']['Running'], 'requested service is not running')
            found[name] = info['Id']
        require(expected <= found.keys(), 'requested service missing')
        return found

    before = inspect(False)
    result = call(*prefix, 'start', *names)
    require(inspect(True) == before, 'container replaced during start')
    from chakravyuh.backup_store import write
    write(Path(manifest['state_dir']) / ('frozen-start-' + uuid.uuid4().hex + '.json'),
          {'project': project, 'instance': manifest['instance'], 'running': sorted(expected),
           'containers': {name: {'id': cid, 'image': pins[services[name]['image']]}
                          for name, cid in before.items()}})
    return result


def direct_options(args):
    # Parse only the fixture CLI vocabulary. Never identify the image by
    # searching payload/command arguments for something resembling a pin.
    flags = {'--rm', '-i', '-d', '--read-only', '--init', '--pull=never'}
    options = {'--name', '--label', '--cidfile', '--network', '--user', '--cap-drop',
               '--cap-add', '--security-opt', '--memory', '--memory-swap', '--cpus',
               '--pids-limit', '--tmpfs', '--mount', '--entrypoint', '-p', '--restart',
               '--hostname', '--ipc', '--log-driver', '--log-opt', '--ulimit', '-e',
               '--workdir', '--env'}
    parsed = []
    i = 2
    while i < len(args) and args[i].startswith('-'):
        if args[i] in flags:
            parsed.append((args[i],))
            i += 1
        else:
            require(args[i] in options and i + 1 < len(args), 'unsupported container option')
            parsed.append(args[i:i + 2])
            i += 2
    require(i < len(args), 'missing container image')
    return parsed, i


def inspected_object(call, kind, reference):
    require(isinstance(reference, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', reference),
            'invalid object reference')
    rows = json.loads(call('docker', kind, 'inspect', reference))
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict),
            'ambiguous object identity')
    row = rows[0]
    identity, name = row.get('Id'), row.get('Name')
    require(isinstance(identity, str) and re.fullmatch(r'[0-9a-f]{64}', identity),
            'full inspected Docker identity required')
    require(isinstance(name, str) and (name.removeprefix('/') == reference or
            (len(reference) >= 12 and identity.startswith(reference))), 'object reference mismatch')
    return row


def owned_network_change(args, call):
    """Resolve names once, then operate only on full IDs in the local project."""
    action = args[2]
    require(len(args) == (5 if action == 'connect' else 4), 'unsupported Docker operation')
    network = inspected_object(call, 'network', args[3])
    labels = network.get('Labels') or {}
    project = labels.get('com.docker.compose.project')
    require(isinstance(project, str) and runtime.PROJECT.fullmatch(project)
            and network['Name'].startswith(project + '_')
            and labels.get('io.chakravyuh.owner') == runtime.OWNER, 'incorrect network ownership')
    instance = runtime.load_manifest(project)['instance']
    require(labels.get('io.chakravyuh.instance') == instance, 'incorrect network instance')
    if action == 'rm':
        require(network.get('Containers') == {}, 'network attachments present or unknown')
        return call('docker', 'network', 'rm', network['Id'])
    container = inspected_object(call, 'container', args[4])
    labels = container.get('Config', {}).get('Labels') or {}
    require(labels.get('io.chakravyuh.owner') == runtime.OWNER
            and labels.get('io.chakravyuh.instance') == instance
            and labels.get('com.docker.compose.project', project) == project,
            'incorrect container ownership')
    return call('docker', 'network', 'connect', network['Id'], container['Id'])


def execute(args, call):
    op = args[1]
    if op == 'compose' and '-p' in args:
        index = args.index('-p') + 2
        prefix, action, tail = args[:index], args[index], args[index+1:]
        if action == 'down':
            runtime.ensure_project_owned(runtime.load_manifest(prefix[-1]))
            return call(*args, '--volumes') if '--volumes' not in tail else call(*args)
        if action == 'up':
            return compose_up(prefix, prefix[-1], tail, image_pins(), call)
        require(action in ('config', 'ps', 'stop', 'logs', 'exec'), 'unsupported compose action')
    elif op in ('run', 'create'):
        parsed, i = direct_options(args)
        ref = args[i]
        expected = image_pins().get(ref)
        require(expected and ref.endswith('@' + expected), 'direct container requires approved immutable image')
        flags = {option[0] for option in parsed}
        values = {}
        for option in parsed:
            if len(option) == 2:
                values.setdefault(option[0], []).append(option[1])
        labels = values.get('--label', [])
        require('io.chakravyuh.owner=' + runtime.OWNER in labels and
                any(re.fullmatch(r'io\.chakravyuh\.instance=[0-9a-f]{32}', v) for v in labels),
                'missing direct container ownership')
        oneshot = op == 'run'
        if oneshot:
            require('--rm' in flags and '-d' not in flags, 'unsupported transient lifecycle')
        create_flags = [word for option in parsed if option[0] not in ('--rm', '--pull=never')
                        for word in option]
        cid = call('docker', 'create', '--pull=never', *create_flags, *args[i:])
        require(re.fullmatch('[0-9a-f]{64}', cid), 'invalid created identity')
        owned = False
        try:
            row = json.loads(call('docker', 'inspect', cid))[0]
            actual_labels = row['Config']['Labels']
            owned = row['Id'] == cid and all(actual_labels.get(k) == v for k, v in
                                             (label.split('=', 1) for label in labels))
            require(owned and row['Image'] == expected and row['Config']['Image'] == ref,
                    'direct container identity mismatch')
            host = row['HostConfig']
            require(not host['Privileged'] and host['ReadonlyRootfs'] == ('--read-only' in flags),
                    'direct container confinement mismatch')
            if '--network' in flags:
                require(host['NetworkMode'] == values['--network'][0],
                        'direct container network mismatch')
            for flag, field in [('--user', 'User'), ('--entrypoint', 'Entrypoint')]:
                if flag in flags:
                    expected_value = values[flag][0]
                    require(row['Config'][field] == ([expected_value] if flag == '--entrypoint'
                                                      else expected_value), 'direct process profile mismatch')
            for flag, field in [('--cap-drop', 'CapDrop'), ('--cap-add', 'CapAdd'),
                                ('--security-opt', 'SecurityOpt')]:
                requested = set(values.get(flag, []))
                require(set(host[field] or []) == requested, 'direct privileges mismatch')
            for flag, field in [('--memory', 'Memory'), ('--memory-swap', 'MemorySwap'),
                                ('--pids-limit', 'PidsLimit'), ('--cpus', 'NanoCpus')]:
                if flag in flags:
                    limit = values[flag][0]
                    scale = 10**9 if flag == '--cpus' else 1
                    if limit.endswith('m'):
                        limit, scale = limit[:-1], 1024**2
                    require(host[field] == int(Decimal(limit) * scale), 'direct resource limit mismatch')
            if not oneshot:
                return cid
            output = call('docker', 'start', '-a', cid)
            final = json.loads(call('docker', 'inspect', cid))[0]
            require(final['Id'] == cid and final['Image'] == expected and not final['State']['Running']
                    and final['State']['ExitCode'] == 0, 'transient container failed')
            return output
        except BaseException:
            if owned and not oneshot:
                call('docker', 'rm', '-v', cid)
            raise
        finally:
            if owned and oneshot:
                call('docker', 'rm', '-f', '-v', cid)
    elif op == 'network' and len(args) > 2 and args[2] in ('connect', 'rm'):
        return owned_network_change(args, call)
    elif op == 'rm':
        return call(*args[:2], '-v', *args[2:]) if '-v' not in args else call(*args)
    else:
        require(op in ('info', 'version', 'ps', 'inspect', 'exec', 'cp', 'start', 'stop',
                       'restart', 'kill', 'logs', 'wait', 'stats', 'top', 'network',
                       'container', 'volume', 'image', 'compose'), 'unsupported Docker operation')
        if op in ('image', 'container', 'volume', 'network', 'compose'):
            require(args[2] in ('ls', 'inspect', 'version'), 'unsupported Docker operation')
    return call(*args)
