"""Finite signed artifact format and external deployment-version authorization."""

import base64
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from chakravyuh import backup_store as store, runtime
from chakravyuh.evidence import canonical

IMAGE = 'python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70'
DOMAIN = b'CHAKRAVYUH-ARTIFACT-v1\0'
SCOPES = ('a', 'b')
KINDS = ('source', 'configuration', 'build')
MAX_PLAIN = 12288
MAX_CATALOG = 160000
HEX = re.compile(r'[a-f0-9]{64}\Z')
CIPHER = re.compile(r'vault:v[1-9][0-9]*:[A-Za-z0-9+/=]{1,24576}\Z')


def digest(value):
    return hashlib.sha256(value).hexdigest()


def custody(manifest):
    return store.roots(manifest['project'])[1] / 'artifacts'


def initialize(manifest, *, source=None):
    directory = custody(manifest)
    directory.mkdir(mode=0o700)
    if source is None:
        key = Ed25519PrivateKey.generate()
        values = {'signing.key': key.private_bytes_raw(), 'signing.pub': key.public_key().public_bytes_raw(),
                  'allowed.json': canonical({'schema': 'artifact-authorization-v1', 'releases': {}})}
    else:
        values = {name: store.private(Path(source) / name).read_bytes()
                  for name in ('signing.key', 'signing.pub', 'allowed.json')}
        key = Ed25519PrivateKey.from_private_bytes(values['signing.key'])
        if key.public_key().public_bytes_raw() != values['signing.pub']:
            raise runtime.RuntimeFailure('artifact custody binding mismatch')
        validate_policy(json.loads(values['allowed.json']))
    for name, value in values.items():
        store.write(directory / name, value)


def validate_policy(policy):
    if (not isinstance(policy, dict) or set(policy) != {'schema', 'releases'}
            or policy['schema'] != 'artifact-authorization-v1' or not isinstance(policy['releases'], dict)
            or not set(policy['releases']) <= set(SCOPES)):
        raise runtime.RuntimeFailure('invalid artifact authorization')
    for value in policy['releases'].values():
        if (not isinstance(value, dict) or set(value) != {'version', 'digest'}
                or type(value['version']) is not int or not 1 <= value['version'] <= 1000000
                or not isinstance(value['digest'], str) or not HEX.fullmatch(value['digest'])):
            raise runtime.RuntimeFailure('invalid artifact version authorization')
    return policy


def policy(manifest):
    path = store.private(custody(manifest) / 'allowed.json')
    if path.stat().st_size > 4096:
        raise runtime.RuntimeFailure('artifact policy exceeds bound')
    return validate_policy(json.loads(path.read_text()))


def bundle(source, configuration):
    if not isinstance(source, bytes) or not 0 < len(source) <= 8192 or not isinstance(configuration, dict):
        raise runtime.RuntimeFailure('invalid artifact build input')
    config = canonical(configuration)
    if len(config) > 2048:
        raise runtime.RuntimeFailure('artifact configuration exceeds bound')
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, value in (('source.py', source), ('configuration.json', config)):
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), value)
    result = buffer.getvalue()
    unpack(result)
    return result


def unpack(value):
    """No extraction, imports or execution of archive content during validation."""
    if not isinstance(value, bytes) or not 0 < len(value) <= MAX_PLAIN:
        raise runtime.RuntimeFailure('artifact build exceeds bound')
    try:
        with zipfile.ZipFile(io.BytesIO(value)) as archive:
            entries = archive.infolist()
            if (len(entries) != 2 or {v.filename for v in entries} != {'source.py', 'configuration.json'}
                    or any(v.compress_type != zipfile.ZIP_STORED or v.flag_bits & 1 for v in entries)
                    or any(v.file_size != v.compress_size or not 0 < v.file_size <= 8192 for v in entries)):
                raise ValueError
            source, config = archive.read('source.py'), archive.read('configuration.json')
            if len(config) > 2048 or not isinstance(json.loads(config), dict):
                raise ValueError
            source.decode('utf-8')
            return source, config
    except (ValueError, KeyError, UnicodeError, zipfile.BadZipFile, RuntimeError) as exc:
        raise runtime.RuntimeFailure('invalid finite artifact build') from exc


def sign(manifest, scope, version, objects):
    value = {'schema': 'artifact-release-v1', 'scope': scope, 'version': version, 'image': IMAGE, 'objects': objects}
    key = Ed25519PrivateKey.from_private_bytes(store.private(custody(manifest) / 'signing.key').read_bytes())
    result = {'value': value, 'signature': key.sign(DOMAIN + canonical(value)).hex()}
    verify(result, key.public_key().public_bytes_raw())
    return result


def verify(envelope, pin, allowed=None):
    try:
        if not isinstance(envelope, dict) or set(envelope) != {'value', 'signature'}:
            raise ValueError
        value = envelope['value']
        if (not isinstance(value, dict) or set(value) != {'schema', 'scope', 'version', 'image', 'objects'}
                or value['schema'] != 'artifact-release-v1' or value['scope'] not in SCOPES
                or type(value['version']) is not int or not 1 <= value['version'] <= 1000000
                or value['image'] != IMAGE or not isinstance(value['objects'], dict)
                or set(value['objects']) != set(KINDS) or not isinstance(envelope['signature'], str)
                or not re.fullmatch(r'[a-f0-9]{128}', envelope['signature'])):
            raise ValueError
        Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(envelope['signature']), DOMAIN + canonical(value))
        for item in value['objects'].values():
            if (not isinstance(item, dict) or set(item) != {'ciphertext', 'cipher_sha256', 'plain_sha256', 'plain_size'}
                    or type(item['plain_size']) is not int or not 0 < item['plain_size'] <= MAX_PLAIN
                    or any(not isinstance(item[k], str) or not HEX.fullmatch(item[k]) for k in ('cipher_sha256', 'plain_sha256'))
                    or not isinstance(item['ciphertext'], str) or not CIPHER.fullmatch(item['ciphertext'])
                    or digest(item['ciphertext'].encode()) != item['cipher_sha256']):
                raise ValueError
        if allowed is not None:
            expected = validate_policy(allowed)['releases'].get(value['scope'])
            if expected != {'version': value['version'], 'digest': digest(canonical(envelope))}:
                raise ValueError
        return value
    except (KeyError, ValueError, TypeError, InvalidSignature, RecursionError) as exc:
        raise runtime.RuntimeFailure('artifact verification rejected') from exc


def verify_catalog(raw, manifest):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_CATALOG:
        raise runtime.RuntimeFailure('artifact catalog exceeds bound')
    try:
        catalog = json.loads(raw)
        if (not isinstance(catalog, dict) or set(catalog) != {'schema', 'releases'}
                or catalog['schema'] != 'artifact-catalog-v1' or not isinstance(catalog['releases'], dict)
                or set(catalog['releases']) != set(SCOPES)):
            raise ValueError
        pin = store.private(custody(manifest) / 'signing.pub').read_bytes()
        authorization = policy(manifest)
        for scope, envelope in catalog['releases'].items():
            if verify(envelope, pin, authorization)['scope'] != scope:
                raise ValueError
        return catalog
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise runtime.RuntimeFailure('artifact catalog rejected') from exc


def plaintext(client, scope, kind, item):
    from chakravyuh.artifact_vault import key_name
    result = client.require('POST', 'transit/decrypt/' + key_name(scope, kind), {'ciphertext': item['ciphertext']})
    try:
        value = base64.b64decode(result['data']['plaintext'], validate=True)
        if len(value) != item['plain_size'] or digest(value) != item['plain_sha256']:
            raise ValueError
        return value
    except (ValueError, KeyError, TypeError) as exc:
        raise runtime.RuntimeFailure('artifact plaintext integrity failed') from exc
