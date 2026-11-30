"""Local owner registration of the one Android personal-profile file. No client grants."""

import base64
from hashlib import sha256
import json
import re
import secrets
import time

from chakravyuh.adapters.android_admission import key_bytes, require_signature, verify_app_key
from chakravyuh.adapters.registry import Registry, RegistrationDenied, identifier
from chakravyuh.adapters.workload import check, sign
from chakravyuh.authority_clock import DeadlineEpoch
from chakravyuh.response_broker import BrokerDenied

DOMAIN = b'CHAKRAVYUH-ANDROID-FILE-REGISTRATION-v1\0'
FIELDS = {'schema', 'system_id', 'resource_id', 'revision', 'profile', 'package', 'minimum_version',
          'apk_signer_sha256', 'tls_sha256', 'installation_key_sha256', 'file_sha256', 'file_bytes', 'operation',
          'invitation_nonce'}
HASH_FIELDS = ('apk_signer_sha256', 'tls_sha256', 'installation_key_sha256', 'file_sha256', 'invitation_nonce')


def validate_preparation(proof, nonce, pin, signer, verifier, now_ns):

    data = json.loads(proof)
    if not isinstance(data, dict) or set(data) != {"chain", "signature", "commitment"}:
        raise ValueError("Invalid file proof envelope")
    claim = data["commitment"]
    if (not isinstance(claim, dict) or set(claim) != {"nonce", "tls_sha256", "key_challenge", "file_bytes", "file_sha256"}
            or claim["nonce"] != nonce or claim["tls_sha256"] != pin
            or type(claim["file_bytes"]) is not int or claim["file_bytes"] != 4096
            or not re.fullmatch("[0-9a-f]{64}", claim["file_sha256"])
            or not re.fullmatch("[0-9a-f]{64}", claim["key_challenge"])):
        raise ValueError("Invalid file proof binding")
    key = verify_app_key(data, claim["key_challenge"], "org.chakravyuh.compat", signer, verifier, now_ns, 4)
    require_signature(key, b"CHAKRAVYUH-ANDROID-FILE-PREPARATION-v1\0", claim,
                      base64.b64decode(data["signature"], validate=True))
    return {"file_bytes": 4096, "file_sha256": claim["file_sha256"],
            "installation_key_sha256": sha256(key_bytes(key)).hexdigest(),
            "created_for_this_challenge": claim["key_challenge"] == nonce}


def verify_registration(envelope, owner):
    try:
        value = check(envelope, owner, DOMAIN, FIELDS, 4096)
    except BrokerDenied as error:
        raise RegistrationDenied('unsigned or malformed Android file registration') from error
    if (value['schema'] != 'android-private-file-v1' or value['profile'] != 'personal'
            or value['package'] != 'org.chakravyuh.compat' or value['operation'] != 'read'
            or type(value['file_bytes']) is not int or value['file_bytes'] != 4096
            or type(value['minimum_version']) is not int or value['minimum_version'] != 4
            or type(value['revision']) is not int or value['revision'] != 1
            or not identifier(value['system_id']) or not identifier(value['resource_id'])
            or not all(identifier(value[k], 64) for k in HASH_FIELDS)):
        raise RegistrationDenied('unsupported Android file binding')
    return value


class FileRegistry(Registry):
    verify = staticmethod(verify_registration)

    @staticmethod
    def native_keys(value):
        return [('android-personal', 'installation', value['installation_key_sha256']),
                ('android-personal', 'private-file', value['resource_id'])]

    def enroll(self, envelope):
        raise RegistrationDenied('Android file enrollment requires a fresh invitation and proof')

    def admit(self, binding, owner, exchange, verifier):
        """Called after local owner approval. Exchange returns a bounded, pinned wire response.

        The caller supplies the already witnessed file and key fingerprints. The live
        challenge exists only for this invocation. No API accepts a saved proof receipt.
        """
        nonce = secrets.token_hex(32)
        envelope = sign({**binding, 'invitation_nonce': nonce}, owner, DOMAIN)
        value = self.verify(envelope, self.owner_public)
        clock = DeadlineEpoch()
        try:
            epoch = clock.challenge()
            expires = time.time_ns() + 120_000_000_000
            proof = exchange(nonce)
            observed = validate_preparation(proof, nonce, value['tls_sha256'], value['apk_signer_sha256'],
                                            verifier, time.time_ns())
            if any(observed[k] != value[k] for k in ('file_bytes', 'file_sha256', 'installation_key_sha256')):
                raise RegistrationDenied('installation proof differs from the owner-approved file binding')
            return self._enroll(envelope, lambda: clock.check(epoch, expires))
        finally:
            clock.close()
