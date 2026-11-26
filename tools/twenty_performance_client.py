"""Measure fixed Twenty reads from one owned client without Docker CLI in the timed path."""

import http.client
import json
from pathlib import Path
import sys
import time

from chakravyuh.authorization import tls_context
from chakravyuh.evidence import canonical
from chakravyuh.sampling import Sampler


class DiskSampler(Sampler):
    def __init__(self, workflow, call, *, file, max_slots):
        super().__init__(workflow, call, max_slots=max_slots, deadline_ns=2_000_000_000)
        self.output = file

    def _append(self, **record):
        self.output.write(canonical(record) + b'\n')
        self.output.flush()
        super()._append(**record)


def window(directory, mode, call, start_ns):
    delay = (start_ns - time.time_ns()) / 1e9
    if delay > 0:
        time.sleep(delay)
    origin = time.monotonic_ns()
    for phase, count, end in (('warmup', 20, 20), ('measured', 120, 140)):
        with (directory / f'{mode}-{phase}.jsonl').open('xb') as output:
            sampler = DiskSampler(mode, call, file=output, max_slots=count).start()
            try:
                sampler.wait_until(origin + end * 1_000_000_000)
            finally:
                sampler.stop()


def main():
    mode, start = sys.argv[1:]
    profile = json.loads(Path('/run/client.json').read_bytes())
    path = '/rest/companies/' + profile['company']['id']
    token = profile['tokens']['target']
    context = tls_context('/run/keys', 'client') if mode != 'direct' else None

    def read():
        headers = {'Authorization': 'Bearer ' + token}
        if context is None:
            connection = http.client.HTTPConnection('server', 3000, timeout=2)
            headers['Host'] = profile['origin_host']
        else:
            connection = http.client.HTTPSConnection(
                'edge', {'baseline': 8444, 'protected': 8443}[mode], context=context, timeout=2)
        try:
            connection.request('GET', path, headers=headers)
            response = connection.getresponse()
            raw = response.read(16385)
            if len(raw) > 16384:
                return response.status, False, 'response_bound'
            company = (json.loads(raw).get('data') or {}).get('company') or {}
            correct = (response.status == 200 and company.get('id') == profile['company']['id']
                       and company.get('name') == profile['company']['name'])
            return response.status, correct, None if correct else 'company_mismatch'
        finally:
            connection.close()

    window(Path('/run/performance'), mode, read, int(start))


if __name__ == '__main__':
    main()
