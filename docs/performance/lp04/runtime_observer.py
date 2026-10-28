"""Explicit isolated-test overlay; never part of the product runtime command.

Captured synthetic bearers are private theft-test witnesses, never telemetry.
The owning probe supplies an 0700 directory not mounted in applications/decoys.
Do not use this overlay for latency claims.
"""
import http.client
import json
import os
from pathlib import Path
import runpy
import sys
import threading
import time

sys.path.insert(0, '/opt/chakra')
from chakravyuh.credential_inventory import CredentialManager
from chakravyuh.vault import Client

ROOT = Path('/run/lp04-observer')
os.umask(0o077)
write_lock = threading.Lock()
WITNESS_BOUND = 4096


def write(directory, name, value):
    """Atomic private write; `directory` is ROOT or a 0700 subdirectory."""
    with write_lock:
        path = directory / name
        tmp = path.with_suffix('.tmp')
        tmp.write_text(json.dumps(value))
        tmp.chmod(0o600)
        tmp.replace(path)


def claim(point):
    """Consume the single armed control command, once, for this fault point."""
    control = ROOT / 'control.json'
    try:
        command = json.loads(control.read_text())
    except (FileNotFoundError, ValueError):
        return None
    if command.get('point') != point:
        return None
    try:
        control.rename(ROOT / 'claimed.json')
    except FileNotFoundError:
        return None
    return command


def fault(point, fields):
    command = claim(point)
    if command is None:
        return None
    write(ROOT, 'event.json', dict(fields, id=command['id'], point=point))
    if command['action'] == 'drop':
        raise http.client.RemoteDisconnected('isolated native reply-loss injection')
    if command['action'] == 'malform':
        return 'malform'
    deadline = time.monotonic() + 10
    while not (ROOT / 'release').exists():
        if time.monotonic() >= deadline:
            raise TimeoutError('isolated fault barrier expired')
        time.sleep(.005)


original_call = Client.call


def call(self, method, path, *args, **kwargs):
    result = original_call(self, method, path, *args, **kwargs)
    status, value, _ = result
    if path.startswith('auth/token/create/family-v1-') and status == 200:
        # Mint already occurred, but the manager has not received its reply.
        write(ROOT, 'mint-witness.json', value['auth'])
        fault('mint_reply', {'accessor': value['auth']['accessor']})
    elif path.startswith('transit/') and status == 200:
        if fault('transit_reply', {'path': path}) == 'malform':
            # Real Vault decryption already happened; return unusable plaintext.
            return status, {'data': {'plaintext': 'not-valid-base64'}}, 0.0
    return result


original_login = Client.login


def login(self, actor):
    value = original_login(self, actor)
    if actor.startswith('crypto-issuer-'):
        # Private witness: the executor's current controller accessor, used to
        # prove definitive-controller-loss recovery. Never public evidence.
        write(ROOT, 'controller-' + actor + '.json',
              {'accessor': value['accessor'], 'policies': value.get('policies')})
    return value


Client.login = login

original_acquire = CredentialManager.acquire


def acquire(self, identity, operation, resource, action):
    token, handle = original_acquire(self, identity, operation, resource, action)
    directory = ROOT / 'witnesses'
    with write_lock:
        directory.mkdir(mode=0o700, exist_ok=True)
        path = directory / (handle + '.json')
        if not path.exists():
            if len(list(directory.iterdir())) >= WITNESS_BOUND:
                raise RuntimeError('private observer history bound exceeded')
            tmp = path.with_suffix('.tmp')
            tmp.write_text(json.dumps(dict(token=token, handle=handle,
                family=identity['family'], epoch=identity['epoch'], resource=resource,
                action=action, operation=operation)))
            tmp.chmod(0o600)
            tmp.replace(path)
    fault('accessor_committed', {'handle': handle, 'operation': operation})
    return token, handle


Client.call = call
CredentialManager.acquire = acquire
if __name__ == '__main__':
    runpy.run_module('runtime.authorization_server', run_name='__main__')
