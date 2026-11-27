"""Archived records require the pinned trust, stream tails and signed native effects."""

import copy
import json
import unittest

from chakravyuh import runtime
from chakravyuh.system_replay import CAPTURES, SystemCapture


class SystemReplayTests(unittest.TestCase):
    def test_substituted_trust_tail_or_report_is_refused(self):
        label, filename, trust, tails = CAPTURES[0]
        source = json.loads((runtime.ROOT / 'docs/evidence' / filename).read_bytes())['qualification']['export']
        for section in ('public_trust', 'pinned_tails', 'report'):
            with self.subTest(section=section):
                export = copy.deepcopy(source)
                if section == 'report':
                    export[section]['value']['artifacts']['adapter_broker']['entries'].pop()
                else:
                    export[section] = {}
                with self.assertRaises(ValueError):
                    SystemCapture(label, export, trust, tails)
