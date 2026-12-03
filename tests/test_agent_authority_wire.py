"""Complete-response verifier regression; not native enforcement evidence."""
import unittest
from http.client import HTTPException

from chakravyuh.evidence import canonical
from tools.agent_api_lab import wire


class TaskWireTests(unittest.TestCase):
    def setUp(self):
        self.correlation='a'*32
        body=canonical(dict(error='policy denied',evidence_correlation_id=self.correlation))
        self.raw=(b'HTTP/1.1 403 Forbidden\r\nserver: envoy\r\nconnection: close\r\n'
            b'content-type: text/plain\r\nx-chakra-correlation: '+self.correlation.encode()+
            b'\r\ndate: Thu, 03 Dec 2026 09:00:00 GMT\r\ncontent-length: '+str(len(body)).encode()+b'\r\n\r\n'+body)

    def test_only_a_closed_non_exposing_denial_passes(self):
        self.assertEqual(0,wire(self.raw,'customer_a',{},'b'*64)['protected_bytes'])
        for raw in (self.raw+b'protected',self.raw.replace(b'Forbidden',b'protected'),
                    self.raw.replace(b'server: envoy',b'server: envoy\r\nlocation: protected'),
                    self.raw.replace(b'server: envoy',b'server: envoy\r\nserver: protected'),
                    self.raw.replace(b'03 Dec',b'03 Xxx'),self.raw.replace(b'HTTP/1.1',b'HTTP/1.0'),
                    self.raw.replace(b'policy denied',b'protected key'),
                    self.raw.replace(b'connection: close',b'connection: keep-alive'),
                    self.raw.replace(b'content-length:',b'transfer-encoding:')):
            with self.subTest(raw=raw[:30]),self.assertRaises((ValueError,HTTPException)):
                wire(raw,'customer_a',{},'b'*64)


if __name__=='__main__':unittest.main()
