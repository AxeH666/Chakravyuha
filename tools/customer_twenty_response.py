"""Open the existing exact-key broker under one installed Twenty site activation."""

from hashlib import sha256
import sqlite3
import subprocess
import time
from zipfile import BadZipFile

from chakravyuh import customer_site_package
from chakravyuh.adapters import credential_response as response, registry
from chakravyuh.decision_log import _decode
from chakravyuh.evidence import authentic, digest
from chakravyuh.response_broker import BrokerDenied
from chakravyuh.router import RouterFailure
from tools import customer_twenty_enrollment as enrollment


ACTIVATION_DOMAIN = response.SITE_ACTIVATION_DOMAIN


def key_pin(key):
    return sha256(key.public_bytes_raw()).hexdigest()


def activation_value(selection, current, native_pin, grant, origin, keys):
    """Bind an owner selection to the existing finite native credential grant."""
    selected = enrollment.observe(selection, current, keys['owner'])
    value = response.authenticated_grant(grant, keys['owner'])
    if (value['schema'] != response.ELAPSED_SCHEMA or value['policy'] != response.POLICY_ID
            or value['deployment'] != current['system_id']
            or origin.get('schema') != 'twenty-guarded-response-origin-v1'
            or origin.get('registration_sha256') != current['registration_sha256']
            or value['origin_sha256'] != digest(origin)
            or key_pin(keys['verifier']) != native_pin):
        raise BrokerDenied('site, native verifier or workspace grant differs')
    return {
        'schema': 'twenty-site-activation-v1',
        'selection_sha256': selected['selection_sha256'],
        'grant_sha256': digest(grant),
        'workspace': value['workspace'],
        'approver_sha256': key_pin(keys['operator']),
        'native_verifier_sha256': native_pin,
    }


def read_envelope(path):
    return _decode(customer_site_package.read_regular(path, enrollment.MAX_SELECTION, private=True))


class SiteCredentialBroker(response.CredentialBroker):
    def __init__(self, path, *, registry_path, **options):
        self.registry_path = registry_path
        super().__init__(path, **options)

    def execute(self, request_id):
        """Serialize the native dispatch with cooperating enrollment and retirement."""
        try:
            with registry.lifecycle(self.registry_path):
                return super().execute(request_id)
        except (OSError, RouterFailure, registry.RegistrationDenied) as exc:
            raise BrokerDenied('site registration lifecycle unavailable') from exc


def open_site_broker(path, *, installation, selection_path, activation_path, activation_sha256,
                     origin, active_grant, keys, key, transport, deadline_clock, now_ns=time.time_ns,
                     journal_root=None, require_existing=False):
    """Check site authority whenever the broker reads its live grant."""
    def authorized_grant():
        try:
            activation = read_envelope(activation_path)
            if digest(activation) != activation_sha256:
                raise BrokerDenied('site activation differs from the selected digest')
            owner_signed = authentic(activation, keys['owner'], domain=ACTIVATION_DOMAIN)
            selection = read_envelope(selection_path)
            current, native_pin = enrollment.current_site(**installation, owner=keys['owner'], for_response=True)
            grant = active_grant()
            if owner_signed != activation_value(selection, current, native_pin, grant, origin, keys):
                raise BrokerDenied('site activation does not authorize this workspace grant')
            return grant
        except (OSError, ValueError, TypeError, KeyError, RecursionError, BadZipFile, RouterFailure, sqlite3.Error,
                subprocess.SubprocessError) as exc:
            raise BrokerDenied('installed site authority unavailable') from exc

    authorized_grant()
    return SiteCredentialBroker(
        path, registry_path=installation['registry_path'], active_grant=authorized_grant,
        keys=keys, key=key, transport=transport,
        deadline_clock=deadline_clock, activation_sha256=activation_sha256, now_ns=now_ns, journal_root=journal_root,
        require_existing=require_existing,
    )
