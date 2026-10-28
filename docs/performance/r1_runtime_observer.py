"""Isolated native R1 fault overlay; never a product command or latency cohort."""
import runpy
import sys
import threading

sys.path.insert(0, '/opt/chakra')
# The owning probe copies the existing LP04 observer beside this script. Its
# private witnesses and bounded barriers remain outside application mounts.
import lp04_runtime_observer as observer
from chakravyuh import authorization
from chakravyuh.credential_inventory import CredentialManager
from chakravyuh.resource_access import ResourceAccess
from runtime.transport import PersistentHandler

current = threading.local()
original_prepare = ResourceAccess.prepare
original_acquire = CredentialManager.acquire
original_request = authorization.request
original_send_response = PersistentHandler.send_response


def prepare(self, identity, operation, target, action, body):
    current.operation = operation
    observer.fault('registered', dict(operation=operation))
    result = original_prepare(self, identity, operation, target, action, body)
    observer.fault('prepared', dict(operation=operation))
    if observer.fault('serialization', dict(operation=operation)) == 'malform':
        cycle = []; cycle.append(cycle)
        return result[0], cycle, result[2]
    return result


def acquire(self, identity, operation, resource, action):
    # ResourceAccess has already committed the actual native capability and
    # holds its preparation lock. No credential has yet been requested here.
    observer.fault('capability_committed', dict(operation=operation))
    return original_acquire(self, identity, operation, resource, action)


def request(context, host, *args, **kwargs):
    result = original_request(context, host, *args, **kwargs)
    operation = (kwargs.get('headers') or {}).get('X-Chakra-Operation')
    if operation:
        observer.fault('backend_reply', dict(operation=operation))
        if observer.fault('receipt_reply', dict(operation=operation)) == 'malform':
            status, value, elapsed = result
            return status, dict(value, operation_id='f'*32), elapsed
    return result


def send_response(self, code, message=None):
    if code == 200 and not self.path.startswith('/check/'):
        observer.fault('output', dict(operation=getattr(current, 'operation', None)))
    return original_send_response(self, code, message)


ResourceAccess.prepare = prepare
CredentialManager.acquire = acquire
authorization.request = request
PersistentHandler.send_response = send_response
runpy.run_module('runtime.authorization_server', run_name='__main__')
