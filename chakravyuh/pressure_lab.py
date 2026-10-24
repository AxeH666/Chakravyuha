"""Full local company with bounded app-to-database execution, never arbitrary SQL."""

import argparse
import json
from pathlib import Path

from chakravyuh import backup_lab, backup_store as files, business_lab, escape_lab, runtime
from chakravyuh.evidence import canonical

VERSION = 'bounded-executor-v1'


def enable(manifest):
    state = Path(manifest['state_dir'])
    if not manifest.get('escape_enabled') or manifest.get('pressure_enabled'):
        raise runtime.RuntimeFailure('fresh guarded company required')
    # Enabling changes credential/mount ownership. It is a fresh-start operation,
    # never an in-place promise that an already compromised process forgot SQL.
    if (state/'protected-pgdata/PG_VERSION').exists():
        raise runtime.RuntimeFailure('pressure boundary requires a fresh database')
    from chakravyuh import trap_registry
    trap_registry.initialize(manifest)
    (state/'pressure-rpc').mkdir(mode=0o700)
    for scope in ('a','b'): (state/'pressure-rpc'/scope).mkdir(mode=0o700)
    for name in ('authorization', 'business-a', 'business-b'):
        path = state/(name+'.json')
        config = json.loads(files.private(path).read_text())
        config['pressure_boundary'] = VERSION
        files.replace_private(path, canonical(config))
    _, custody = files.roots(manifest['project'])
    files.write(custody/'pressure-required.json', {'pressure_boundary': VERSION})
    manifest['pressure_enabled'] = True
    files.replace_private(state/'manifest.json', canonical(manifest))


def bootstrap(project):
    manifest = escape_lab.bootstrap(project)
    enable(manifest)
    return manifest


def require(manifest):
    state = Path(manifest['state_dir'])
    _, custody = files.roots(manifest['project'])
    marker = custody/'pressure-required.json'
    if not manifest.get('pressure_enabled'):
        if marker.exists(): raise runtime.RuntimeFailure('required pressure boundary cannot be disabled')
        return
    if (not manifest.get('escape_enabled') or not manifest.get('encrypted_resources')
            or json.loads(files.private(marker).read_text()) != {'pressure_boundary': VERSION}):
        raise runtime.RuntimeFailure('pressure boundary binding invalid')
    files.private(state/'pressure-rpc', directory=True)
    for scope in ('a','b'): files.private(state/'pressure-rpc'/scope, directory=True)
    for name in ('authorization', 'business-a', 'business-b'):
        config = json.loads(files.private(state/(name+'.json')).read_text())
        if config.get('pressure_boundary') != VERSION:
            raise runtime.RuntimeFailure('required pressure configuration absent')
    config = json.loads(business_lab.compose(manifest, 'config', '--format', 'json'))
    for name in ('business-a', 'business-b'):
        mounts = config['services'][name]['volumes']
        if (any(m['target'] in ('/run/business-pg', '/run/keys/business.password', '/run/resource-pg') for m in mounts)
                or not any(m['target'] == '/run/data-rpc' and m['read_only'] and m['source'] == str(state/'pressure-rpc'/name[-1]) for m in mounts)):
            raise runtime.RuntimeFailure('untrusted workload database mount boundary invalid')


def start(manifest):
    require(manifest)
    escape_lab.start(manifest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('bootstrap', 'prepare', 'up', 'down'))
    parser.add_argument('--project', default='chakravyuh-pressure')
    args = parser.parse_args()
    m = bootstrap(args.project) if args.command == 'bootstrap' else runtime.load_manifest(args.project)
    if args.command == 'prepare':
        from chakravyuh import artifact_lab
        backup_lab.prepare(m); artifact_lab.seed(m)
    elif args.command == 'up': start(m)
    elif args.command == 'down': business_lab.stop(m)
    print(json.dumps({'project': m['project'], 'command': args.command, 'product_acceptance': 'NOT TESTED'}))
