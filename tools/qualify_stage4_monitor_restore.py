"""Restore copies of the four retained Stage 4 fault ledgers without touching live sources."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh.evidence import authentic, digest
from chakravyuh.feed_health import DOMAIN, Feed, FeedHealth
from tools import qualify_docker_observation as fixture
from tools.qualify_feed_faults import verify_fault_journals

MAX_CAPTURE_BYTES = 16 * 1024 * 1024


def read_capture(path):
    with path.open('rb') as stream:
        captured = stream.read(MAX_CAPTURE_BYTES + 1)
    if len(captured) > MAX_CAPTURE_BYTES:
        raise ValueError('capture exceeds the rehearsal limit')
    return captured


def restore(source, destination):
    with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as original:
        original.execute('PRAGMA query_only=ON')
        destination.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(destination)) as snapshot:
            original.backup(snapshot)
            if snapshot.execute('PRAGMA quick_check').fetchone() != ('ok',):
                raise ValueError('copied journal failed SQLite integrity check')
            for table in ('observation', 'conflict', 'head', 'trust'):
                ordered = f'SELECT * FROM {table} ORDER BY 1,2,3' if table != 'trust' else 'SELECT * FROM trust'
                if table == 'observation':
                    ordered += ',4,5'
                if original.execute(ordered).fetchall() != snapshot.execute(ordered).fetchall():
                    raise ValueError('copied journal does not match retained source facts')


def run(cohort, expected_capture_hashes, output):
    output.mkdir(mode=0o700)
    result = {'scope': 'local projection evidence restore rehearsal under the same host owner',
              'status': 'INCOMPLETE', 'sources': [],
              'source_revision': fixture.run('git', 'rev-parse', 'HEAD'),
              'source_dirty': bool(fixture.run('git', 'status', '--porcelain'))}
    try:
        captures = sorted(cohort.glob('*/collector-private.json'))
        if len(captures) != 4 or len(expected_capture_hashes) != 4:
            raise ValueError('captured histories do not match the pinned input list')
        raw = [read_capture(path) for path in captures]
        pins = [hashlib.sha256(value).hexdigest() for value in raw]
        if set(pins) != set(expected_capture_hashes):
            raise ValueError('captured histories do not match the pinned input list')
        for source, data, capture_pin in zip(captures, raw, pins, strict=True):
            started = time.monotonic_ns()
            outer = source.parent
            journal = outer/'observer'
            captured = json.loads(data)
            faults = captured['faults']
            initial = captured['responses'][0]['receipt']
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(captured['feed_public']))
            value = authentic(initial, key, domain=DOMAIN)
            feed = Feed(value['owner_id'], value['system_id'], value['source_id'], key)
            binding = value['binding_sha256']
            destination = output / f'profile-{len(result["sources"]) + 1}'
            destination.mkdir(mode=0o700)
            for name in ('clock', 'capacity', 'conflict', 'disconnect', 'duplicate', 'reorder', 'feeds'):
                restore(journal/(name+'.sqlite'), destination/(name+'.sqlite'))
            for path in journal.iterdir():
                if path.name in {'feed-public.json', 'link-down', 'link-up'} or path.name.startswith('fault-sample-'):
                    shutil.copyfile(path, destination / path.name)
            rows = verify_fault_journals(destination, key, feed.identity, binding, faults)
            before = time.monotonic_ns()
            replay = FeedHealth(destination/'feeds.sqlite', [feed])
            with closing(sqlite3.connect((destination/'feeds.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
                body, recorded = db.execute('SELECT envelope, digest FROM observation ORDER BY epoch DESC,sequence DESC LIMIT 1').fetchone()
            head = json.loads(body)
            value = authentic(head, key, domain=DOMAIN)
            if digest(head) != recorded or value['state'] != 'ready':
                raise ValueError('restored candidate does not have the expected signed ready head')
            status = replay.describe(feed.identity[:2], binding)
            prior, = status['feeds']
            disposition = replay.record(head)
            confirmation, = replay.describe(feed.identity[:2], binding)['feeds']
            if (status['current_protection'] != 'unknown' or prior['state'] != 'unknown'
                    or disposition != 'duplicate' or confirmation != prior
                    or prior['reason'] != 'awaiting_observation_after_restart'):
                raise ValueError('restored signed history conferred current health')
            result['sources'].append(dict(fault_rows_authenticated=rows, restored_data_bytes=sum(
                path.stat().st_size for path in destination.glob('*.sqlite')),
                restore_and_verification_ms=(time.monotonic_ns() - started) / 1e6,
                restart_and_replay_check_ms=(time.monotonic_ns() - before) / 1e6,
                retained_observer_capture_sha256=capture_pin,
                retained_head=recorded, restored_health=confirmation['state'], prior_frame=disposition))
        if len(result['sources']) != 4 or sum(item['fault_rows_authenticated'] for item in result['sources']) != 32836:
            raise ValueError('fault restore cohort count differs')
        result['status'] = 'LOCAL_RESTORE_PASS'
    except Exception as error:
        result['error_type'] = type(error).__name__
        raise
    finally:
        fixture.write(output / 'result.json', result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-cohort', required=True, type=Path)
    parser.add_argument('--pins', required=True, type=Path,
                        help='JSON list of independently recorded collector capture SHA-256 values')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    run(args.source_cohort.absolute(), json.loads(args.pins.read_bytes()), args.output.absolute())


if __name__ == '__main__':
    main()
