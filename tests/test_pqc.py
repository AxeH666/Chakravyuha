import tempfile
import unittest
from pathlib import Path
from chakravyuh.pqc_endpoint import Endpoint, encode, decode


class PQCTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root/'a').mkdir(); (root/'b').mkdir()
        self.a, self.b = Endpoint('signer',root/'a'), Endpoint('recipient',root/'b')
        a, b = self.a.call('init',{}), self.b.call('init',{})
        self.a.call('bind',b); self.b.call('bind',a)
        self.message = encode(b'synthetic artifact'); self.context = encode(b'local-demo')

    def test_signature_and_context_binding(self):
        signed = self.a.call('sign',dict(message=self.message,context=self.context,wrong_key=False))
        request = dict(message=self.message,context=self.context,**signed)
        self.assertTrue(self.b.call('verify',request)['verified'])
        request['context'] = encode(b'other')
        self.assertFalse(self.b.call('verify',request)['verified'])

    def test_kem_implicit_rejection_requires_key_confirmation(self):
        kem = self.a.call('encapsulate',dict(message=self.message))
        request = dict(message=self.message,wrong_key=False,**kem)
        self.assertTrue(self.b.call('confirm',request)['confirmed'])
        request['wrong_key'] = True
        self.assertFalse(self.b.call('confirm',request)['confirmed'])
        request['wrong_key'] = False
        value = bytearray(decode(request['ciphertext'],1088)); value[0] ^= 1
        request['ciphertext'] = encode(value)
        self.assertFalse(self.b.call('confirm',request)['confirmed'])

    def test_roles_schema_and_no_export(self):
        for op, data in [('export',{}), ('info',{'private':True}), ('sign',dict(message=self.message,context=self.context,wrong_key=False))]:
            with self.assertRaises(ValueError): self.b.call(op,data)
        with self.assertRaises(ValueError): self.a.call('sign',dict(message=self.message,context=self.context,wrong_key=1))

    def test_seed_and_peer_cannot_be_replaced(self):
        original = self.a.key().public_key().public_bytes_raw()
        with self.assertRaises(FileExistsError): self.a.call('init',{})
        self.assertEqual(original,self.a.key().public_key().public_bytes_raw())
        with self.assertRaises(FileExistsError): self.a.call('bind',{'public_key':encode(self.b.key().public_key().public_bytes_raw())})
        self.assertEqual(self.a.call('info',{})['seed_mode'],'0o600')

    def test_input_bounds(self):
        for value in ('!',encode(b'x'*4097),7):
            with self.assertRaises((ValueError,TypeError)): decode(value,4096)
