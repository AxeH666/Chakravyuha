"""Finite, owner-driven PQC demonstration endpoint. No network listener/export API."""
import base64
import json
import os
from pathlib import Path
import sys
import time

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

DOMAIN = b'CHAKRAVYUH-PQC-KEY-CONFIRMATION-v1\0'


def encode(value):
    return base64.b64encode(value).decode('ascii')


def decode(value, maximum):
    if not isinstance(value, str) or len(value) > 4*((maximum+2)//3):
        raise ValueError('invalid encoding')
    result = base64.b64decode(value, validate=True)
    if len(result) > maximum:
        raise ValueError('invalid length')
    return result


class Endpoint:
    def __init__(self, role, directory):
        if role not in ('signer', 'recipient'):
            raise ValueError('invalid role')
        self.role, self.directory = role, Path(directory)

    def write(self, name, data):
        with open(os.open(self.directory/name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600), 'wb') as output:
            output.write(data)

    def key(self, wrong=False):
        cls = mldsa.MLDSA65PrivateKey if self.role == 'signer' else mlkem.MLKEM768PrivateKey
        return cls.from_seed_bytes((self.directory/('wrong.seed' if wrong else 'private.seed')).read_bytes())

    def call(self, operation, data):
        schemas = {'init': set(), 'bind': {'public_key'}, 'info': set(),
                   'sign': {'message','context','wrong_key'}, 'verify': {'message','context','signature'},
                   'encapsulate': {'message'}, 'confirm': {'message','ciphertext','tag','wrong_key'}}
        if operation not in schemas or not isinstance(data, dict) or set(data) != schemas[operation]:
            raise ValueError('unknown operation or schema')
        if 'wrong_key' in data and type(data['wrong_key']) is not bool:
            raise ValueError('wrong_key must be boolean')
        if operation == 'init':
            cls = mldsa.MLDSA65PrivateKey if self.role == 'signer' else mlkem.MLKEM768PrivateKey
            key, wrong = cls.generate(), cls.generate()
            self.write('private.seed', key.private_bytes_raw())
            self.write('wrong.seed', wrong.private_bytes_raw())
            return {'public_key': encode(key.public_key().public_bytes_raw())}
        if operation == 'bind':
            public = decode(data['public_key'], 1952)
            cls = mlkem.MLKEM768PublicKey if self.role == 'signer' else mldsa.MLDSA65PublicKey
            cls.from_public_bytes(public)
            self.write('peer.public', public)
            return {'bound': True}
        if operation == 'info':
            return {'role': self.role, 'cryptography': cryptography.__version__, 'openssl': backend.openssl_version_text(),
                    'uid': os.getuid(), 'algorithms': ['ML-DSA-65','ML-KEM-768','HMAC-SHA256'],
                    'seed_mode': oct((self.directory/'private.seed').stat().st_mode & 0o777),
                    'peer_bound': (self.directory/'peer.public').is_file()}
        message = decode(data['message'], 4096)
        if operation in ('sign','verify'):
            context = decode(data['context'], 255)
            if operation == 'sign' and self.role == 'signer':
                return {'signature': encode(self.key(data['wrong_key']).sign(message, context))}
            if operation == 'verify' and self.role == 'recipient':
                signature = decode(data['signature'], 3309)
                key = mldsa.MLDSA65PublicKey.from_public_bytes((self.directory/'peer.public').read_bytes())
                try:
                    key.verify(signature, message, context)
                    return {'verified': True}
                except InvalidSignature:
                    return {'verified': False}
        if operation == 'encapsulate' and self.role == 'signer':
            key = mlkem.MLKEM768PublicKey.from_public_bytes((self.directory/'peer.public').read_bytes())
            secret, ciphertext = key.encapsulate()
            mac = hmac.HMAC(secret, hashes.SHA256()); mac.update(DOMAIN+message)
            return {'ciphertext': encode(ciphertext), 'tag': encode(mac.finalize())}
        if operation == 'confirm' and self.role == 'recipient':
            ciphertext, tag = decode(data['ciphertext'], 1088), decode(data['tag'], 32)
            secret = self.key(data['wrong_key']).decapsulate(ciphertext)
            mac = hmac.HMAC(secret, hashes.SHA256()); mac.update(DOMAIN+message)
            try:
                mac.verify(tag)
                return {'confirmed': True}
            except InvalidSignature:
                return {'confirmed': False}
        raise ValueError('operation forbidden for role')


def main():
    if sys.argv[1:] == ['hold']:
        time.sleep(900)
        return
    try:
        raw = sys.stdin.buffer.read(32769)
        if len(raw) > 32768 or len(sys.argv) != 2:
            raise ValueError('invalid input')
        result = Endpoint(os.environ['PQC_ROLE'], '/work').call(sys.argv[1], json.loads(raw))
        print(json.dumps(result))
    except Exception:
        print(json.dumps({'error': 'endpoint request rejected'}))
        sys.exit(1)


if __name__ == '__main__':
    main()
