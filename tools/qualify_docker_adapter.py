"""Owner-run Twenty D1 baseline. No adapter registration or enforcement.

The private profile supplies the loopback origin, a workspace token, a seeded
company ID/name and the exact owned container bindings. Run from the repo root
with PYTHONPATH=. and the pinned Python environment. Results contain synthetic
IDs, timings and bounded native counters. Credentials never enter the report.
"""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from chakravyuh.attempts import AttemptLedger
from chakravyuh.sampling import Sampler, nearest_rank, stats


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class EngineRead(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


def load_profile(path):
    if (path.is_symlink() or path.stat().st_uid != os.getuid()
            or path.stat().st_mode & 0o077):
        raise ValueError('private profile required')
    profile = json.loads(path.read_text())
    origin = urllib.parse.urlsplit(profile['origin'])
    if (origin.scheme != 'http' or origin.hostname != '127.0.0.1'
            or origin.username or origin.password or origin.path
            or origin.query or origin.fragment or origin.port is None):
        raise ValueError('loopback origin required')
    if not re.fullmatch(r'[a-f0-9-]{36}', profile['company_id']):
        raise ValueError('seeded company required')
    if len(profile['containers']) != 4:
        raise ValueError('four owned services required')
    if ({row['service'] for row in profile['containers']} != {'server','worker','db','redis'}
            or len({row['id'] for row in profile['containers']}) != 4):
        raise ValueError('distinct expected services and native IDs required')
    return profile


def inventory(profile):
    rows = []
    for binding in profile['containers']:
        cid = binding['id']
        if not re.fullmatch(r'[a-f0-9]{64}', cid):
            raise ValueError('full container ID required')
        info = json.loads(subprocess.check_output(
            ['docker', 'inspect', cid], timeout=10))[0]
        labels = info['Config']['Labels']
        if (info['Id'] != cid or info['Image'] != binding['image']
                or labels.get('io.chakravyuh.owner') != 'adapter-d1'
                or labels.get('io.chakravyuh.instance') != profile['deployment_id']
                or labels.get('com.docker.compose.project') != profile['project']
                or labels.get('com.docker.compose.service') != binding['service']
                or info['State']['StartedAt'] != binding['started_at']
                or info['State']['Running'] is not True):
            raise ValueError('native binding changed')
        rows.append(dict(binding, running=True,
                         health=info['State'].get('Health', {}).get('Status')))
    return rows


def request(profile, method, path, payload=None, *, authenticated=True):
    headers = {'Content-Type': 'application/json'}
    if authenticated:
        headers['Authorization'] = 'Bearer ' + profile['token']
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(profile['origin'] + path, data, headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(req, timeout=2)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        status = response.status
        raw = response.read(1024 * 1024 + 1)
    try:
        body = json.loads(raw) if len(raw) <= 1024 * 1024 else None
    except (ValueError, UnicodeError):
        body = None
    return status, body


def read_company(profile):
    status, body = request(profile, 'GET', '/rest/companies/' + profile['company_id'])
    record = (body or {}).get('data', {}).get('company', {})
    valid = (status == 200 and record.get('id') == profile['company_id']
             and record.get('name') == profile['company_name'])
    return status, valid, None if valid else 'unexpected_response'


def native_counters(profile, stop, records):
    scheduled = time.monotonic()
    while not stop.is_set():
        for binding in profile['containers']:
            row = {'sample_ns': time.monotonic_ns(), 'service': binding['service']}
            try:
                connection = EngineRead('localhost', timeout=2)
                try:
                    connection.request('GET', '/v1.51/containers/' + binding['id']
                                       + '/stats?stream=false&one-shot=true')
                    response = connection.getresponse()
                    if response.status != 200:
                        raise ValueError('native counters unavailable')
                    value = json.loads(response.read(1024 * 1024))
                finally:
                    connection.close()
                cpu = value['cpu_stats']
                row.update(cpu_ns=cpu['cpu_usage']['total_usage'],
                           system_ns=cpu['system_cpu_usage'],
                           online_cpus=cpu['online_cpus'],
                           memory_bytes=value['memory_stats']['usage'])
            except Exception as error:
                row['error'] = type(error).__name__
            records.append(row)
        scheduled += 1
        stop.wait(max(0, scheduled - time.monotonic()))


def run_block(profile, block):
    # Warm-ups have their own rows and never replace measured failures.
    warmup = Sampler('twenty-company-read', lambda: read_company(profile), max_slots=20,
                     deadline_ns=2_000_000_000).start()
    try:
        warmup.wait_until(warmup.started_ns + 20_000_000_000)
    finally:
        warmup.stop()
    counters, stop = [], threading.Event()
    worker = threading.Thread(target=native_counters, args=(profile, stop, counters))
    worker.start()
    sampler = Sampler('twenty-company-read', lambda: read_company(profile), max_slots=120,
                      deadline_ns=2_000_000_000).start()
    try:
        sampler.wait_until(sampler.started_ns + 120_000_000_000)
    finally:
        sampler.stop()
        stop.set()
        worker.join(timeout=15)
    if worker.is_alive():
        raise RuntimeError('counter worker still running')
    summary = stats(sampler.records)
    summary['p50_ns'] = nearest_rank(summary['latency_ns'], 0.5)
    summary['throughput_per_second'] = summary['succeeded'] / 120
    return {'block': block, 'summary': summary, 'warmup': warmup.records,
            'records': sampler.records, 'native_counters': counters}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('fresh output required')
    profile = load_profile(args.profile)
    ledger = AttemptLedger('adapter-D1-baseline',
        source_revision=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        source_dirty=bool(subprocess.check_output(['git', 'status', '--porcelain'])),
        command='qualify_docker_adapter baseline',
        directory=Path.cwd()/'.local'/'adapter-d1'/'attempts')
    report = {'schema': 'twenty-d1-baseline-v1', 'attempt_id': ledger.attempt_id,
              'mode': 'unattached_application_baseline', 'blocks': [], 'status': 'INCOMPLETE',
              'tool_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'source_revision': ledger.value['source_revision'],
              'source_dirty': ledger.value['source_dirty']}
    args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        report['before'] = inventory(profile)
        for block in range(1, 4):
            report['blocks'].append(run_block(profile, block))
            args.output.write_text(json.dumps(report, indent=2))
            args.output.chmod(0o600)
            print('Completed baseline block', block, flush=True)
        report['after'] = inventory(profile)
        report['status'] = 'PASS' if all(
            row['summary']['slots'] == row['summary']['succeeded'] == 120
            and len(row['warmup']) == 20 and all(r['ok'] for r in row['warmup'])
            and row['native_counters'] and all('error' not in r for r in row['native_counters'])
            for row in report['blocks']) else 'FAIL'
    except Exception as error:
        report['error'] = type(error).__name__
    finally:
        args.output.write_text(json.dumps(report, indent=2))
        args.output.chmod(0o600)
        ledger.update(status=report['status'], finished_ns=time.time_ns(),
                      evidence_path=str(args.output), retained_application=True)
    print(report['status'])
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
