import base64
from copy import deepcopy
from datetime import datetime, timezone
from email.utils import format_datetime
import unittest

from chakravyuh.twenty_task_proof import inspect_response


class TwentyTaskWireTests(unittest.TestCase):
    def setUp(self):
        self.ref = '1' * 32
        self.raw = dict(
            status=403,
            body='',
            headers=[
                ['date', format_datetime(datetime.now(timezone.utc), usegmt=True)],
                ['content-length', '0'],
                ['server', 'envoy'],
                ['x-chakra-correlation', self.ref],
            ],
        )

    def test_zero_exposure_requires_a_closed_denial(self):
        self.assertEqual(inspect_response(self.raw, 'unused', None), (self.ref, None))
        for header in (['location', 'protected'], ['Server', 'envoy'], ['transfer-encoding', 'chunked']):
            with self.subTest(header=header), self.assertRaises(ValueError):
                inspect_response(self.raw | {'headers': self.raw['headers'] + [header]}, 'unused', None)
        for changed in ({'body': base64.b64encode(b'protected').decode()}, {'status': 503}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                inspect_response(self.raw | changed, 'unused', None)
        changed = deepcopy(self.raw)
        changed['headers'][0][1] = 'payload'
        with self.assertRaises(ValueError):
            inspect_response(changed, 'unused', None)
