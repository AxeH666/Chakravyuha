import base64
import unittest

from chakravyuh.twenty_task_proof import inspect_response


class TwentyTaskWireTests(unittest.TestCase):
    def test_zero_exposure_requires_a_closed_denial(self):
        body = (
            b'HTTP/1.1 403 Forbidden\r\nserver: envoy\r\ncontent-length: 0\r\nconnection: close\r\n'
            b'x-chakra-correlation: ' + b'1' * 32 + b'\r\ndate: Mon, 30 Nov 2026 08:00:00 GMT\r\n\r\n'
        )

        def read(payload):
            return inspect_response({'http': base64.b64encode(payload).decode()}, 'unused', None)

        self.assertEqual(read(body)['record'], None)
        for changed in (
            body + b'protected',
            body.replace(b'Forbidden', b'protected'),
            body.replace(b'1.1', b'1.0'),
            body.replace(b'server: envoy', b'server: envoy\r\nserver: protected'),
            body.replace(b'connection: close', b'location: protected'),
            body.replace(b'content-length: 0', b'transfer-encoding: chunked'),
            body.replace(b' GMT', b' protected'),
            body.replace(b'403 Forbidden', b'503 Unavailable'),
        ):
            with self.subTest(payload=changed), self.assertRaises(ValueError):
                read(changed)
