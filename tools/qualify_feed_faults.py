"""Bounded monitoring fault controls and raw receipts for an owned fixture."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time

from chakravyuh.evidence import authentic, canonical, digest, signed
from chakravyuh.feed_health import DOMAIN, MAX_RECORDS, STALE_NS, FeedHealth
from tools.qualify_docker_observation import write


ROOT = Path('/journal')
SECOND = 1_000_000_000
RECOVERY_NS = 15 * SECOND


def check_faults(client, feed, signer, binding, *, root=ROOT):
    receipts = []
    cases = {}

    def ledger(name, **clock):
        return FeedHealth(root / f'{name}.sqlite', [feed], **clock)

    def health(journal):
        view = journal.describe(feed.identity[:2], binding)
        if view['current_protection'] != 'unknown':
            raise ValueError('monitoring attributed a protection effect')
        return view['feeds'][0]

    observer = client('observer')

    def sample(epoch, sequence, source=observer):
        envelope = source.sample(epoch, sequence)
        receipts.append(envelope)
        write(root / f'fault-sample-{len(receipts):03d}.json', envelope)
        return envelope

    def admit(journal, epoch, sequence, source=observer):
        envelope = sample(epoch, sequence, source)
        return journal.record(envelope), envelope

    original = ledger('duplicate')
    initial, first = admit(original, 1, 1)
    before = health(original)
    duplicate = original.record(first)
    cases['duplicate'] = dict(passed=initial == 'recorded' and before['state'] == 'healthy'
                              and duplicate == 'duplicate' and health(original) == before,
                              outcome=duplicate, receipt_unchanged=health(original) == before)

    reordered = ledger('reorder')
    start, _ = admit(reordered, 1, 1)
    reachable_before_gap = health(reordered)['state'] == 'healthy'
    pending = sample(1, 2)
    ahead, newer = admit(reordered, 1, 3)
    gap = health(reordered)
    late = reordered.record(pending)
    cases['reorder'] = dict(passed=start == ahead == 'recorded' and late == 'out_of_order' and reachable_before_gap
                            and pending['value']['state'] == newer['value']['state'] == 'ready'
                            and gap['reason'] == 'sequence_gap' and health(reordered) == gap,
                            outcome=late, recorded_gap=gap['reason'])

    conflicting = ledger('conflict')
    initial, a = admit(conflicting, 1, 1)
    reachable_before_conflict = health(conflicting)['state'] == 'healthy'
    rejected, b = admit(conflicting, 1, 1)
    conflict = health(conflicting)
    cases['same_sequence_conflict'] = dict(passed=initial == 'recorded' and a != b and reachable_before_conflict
        and b['value']['state'] == 'ready'
        and rejected == 'conflicting' and conflict['state'] == 'unknown' and conflict['reason'] == 'conflicting',
        outcome=rejected, reason=conflict['reason'])

    restarted = ledger('reorder')
    replacement = client('observer')
    restart_start = time.monotonic_ns()
    recovered, _ = admit(restarted, 2, 1, replacement)
    restart_ns = time.monotonic_ns() - restart_start
    after_restart = health(restarted)
    old_epoch = restarted.record(sample(1, 4))
    cases['restart_new_epoch'] = dict(passed=recovered == 'recorded' and old_epoch == 'old_epoch'
        and after_restart['state'] == 'healthy' and after_restart['epoch'] == 2
        and health(restarted) == after_restart and restart_ns <= RECOVERY_NS,
        old_epoch=old_epoch, recovery_ns=restart_ns)

    link = ledger('disconnect')
    initial, verified = admit(link, 1, 1)
    reachable = health(link)
    (root / 'disconnect-request').touch(exist_ok=False)

    def signal(name, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            marker = root / name
            if marker.exists():
                return json.loads(marker.read_bytes())
            time.sleep(.025)
        raise TimeoutError(f'fixture signal missing: {name}')

    detached = signal('link-down', 15)
    outage = []
    unavailable_ns = None
    for sequence in range(2, 8):
        target = detached['wall_ns'] + (sequence - 2) * 5 * SECOND
        time.sleep(max(0, (target - time.time_ns()) / SECOND))
        down = sample(1, sequence)
        # One measured no-data receipt is deliberately dropped at ingestion.
        outcome = 'delivery_suppressed' if sequence == 5 else link.record(down)
        unavailable = health(link)
        if sequence == 2:
            unavailable_ns = time.time_ns() - verified['value']['observed_ns']
        outage.append(dict(sequence=sequence, outcome=outcome, state=down['value']['state'],
                           health=unavailable['state'], signed_observed_ns=down['value']['observed_ns'],
                           target_ns=target))
    restored = signal('link-up', 50)
    delivered, first_after_outage = admit(link, 1, 8)
    reconnect_gap = health(link)
    resumed, _ = admit(link, 2, 1)
    reconnect = health(link)
    recovery_ns = time.time_ns() - restored['wall_ns']
    disconnected_ns = restored['monotonic_ns'] - detached['monotonic_ns']
    controlled_drop = [slot['sequence'] for slot in outage if slot['outcome'] == 'delivery_suppressed']
    all_unavailable = all(slot['state'] == 'unavailable' and slot['health'] == 'unknown'
                          and slot['outcome'] in ('recorded', 'delivery_suppressed')
                          and 0 <= slot['signed_observed_ns'] - slot['target_ns'] < 5 * SECOND for slot in outage)
    cases['disconnect_reconnect'] = dict(passed=initial == delivered == resumed == 'recorded'
        and reachable['state'] == 'healthy' and len(outage) == 6 and all_unavailable
        and controlled_drop == [5] and 0 <= unavailable_ns <= STALE_NS
        and disconnected_ns >= 30 * SECOND and reconnect_gap['reason'] == 'sequence_gap'
        and first_after_outage['value']['state'] == 'ready'
        and reconnect['state'] == 'healthy' and 0 <= recovery_ns <= RECOVERY_NS,
        disconnected_ns=disconnected_ns, unavailable_ns=unavailable_ns, recovery_ns=recovery_ns,
        observed_unavailable_slots=outage, deliberately_dropped=controlled_drop,
        reconnect_reason=reconnect_gap['reason'])

    offset = 0
    def wall():
        return time.time_ns() + offset

    clocked = ledger('clock', clock=wall)
    initial, _ = admit(clocked, 1, 1)
    healthy = health(clocked)
    offset = SECOND
    discontinuity = health(clocked)
    offset = 0
    latched = health(clocked)
    clock_recovery_start = time.monotonic_ns()
    clocked = ledger('clock')
    recovered, _ = admit(clocked, 2, 1)
    clock_recovery_ns = time.monotonic_ns() - clock_recovery_start
    cases['clock_discontinuity'] = dict(passed=initial == recovered == 'recorded' and healthy['state'] == 'healthy'
        and discontinuity['reason'] == latched['reason'] == 'clock_discontinuity'
        and health(clocked)['state'] == 'healthy' and clock_recovery_ns <= RECOVERY_NS,
        injected_wall_offset_ns=SECOND, reason=discontinuity['reason'], recovery_ns=clock_recovery_ns)

    queue = ledger('capacity')
    initial, seed = admit(queue, 1, 1)
    reachable_before_pressure = health(queue)['state'] == 'healthy'
    accepted = 1 if initial == 'recorded' else 0
    for sequence in range(2, MAX_RECORDS + 1):
        value = seed['value'] | dict(sequence=sequence, observed_ns=time.time_ns(),
                                     state='unavailable', evidence_sha256=None)
        if queue.record(signed(value, signer, domain=DOMAIN)) == 'recorded':
            accepted += 1
    expired, overflow = admit(queue, 1, MAX_RECORDS + 1)
    after_pressure = health(queue)
    cases['saturated_queue'] = dict(passed=accepted == MAX_RECORDS and expired == 'capacity'
        and reachable_before_pressure and overflow['value']['state'] == 'ready'
        and after_pressure['reason'] == 'capacity' and after_pressure['sequence'] == MAX_RECORDS,
        seeded_records=accepted, rejected_records=1 if expired == 'capacity' else 0,
        outcome=expired, reason=after_pressure['reason'])
    return dict(cases=cases, receipts=receipts)


def verify_fault_journals(root, feed_public, identity, binding, fault_result):
    """Independently reconcile the persisted fault outcomes at fixture exit."""
    frames = fault_result['receipts']
    if json.loads((root / 'feed-public.json').read_bytes()) != {'public': feed_public.public_bytes_raw().hex()}:
        raise ValueError('retained fault public pin differs')
    if [json.loads((root / f'fault-sample-{i:03d}.json').read_bytes()) for i in range(1, len(frames) + 1)] != frames:
        raise ValueError('fault receipt files differ')
    retained = {digest(frame) for frame in frames}
    unavailable = {}
    for frame in frames:
        value = authentic(frame, feed_public, domain=DOMAIN)
        if ((value['owner_id'], value['system_id'], value['source_id']) != identity or value['binding_sha256'] != binding):
            raise ValueError('fault frame scope differs')
        if value['epoch'] == 1 and value['state'] == 'unavailable' and value['evidence_sha256'] is None:
            unavailable[value['sequence'], value['observed_ns']] = frame
    down = json.loads((root / 'link-down').read_bytes())
    up = json.loads((root / 'link-up').read_bytes())
    outage = fault_result['cases']['disconnect_reconnect']
    slots = outage['observed_unavailable_slots']
    if ([slot['sequence'] for slot in slots] != list(range(2, 8))
            or outage['disconnected_ns'] != up['monotonic_ns'] - down['monotonic_ns']
            or outage['disconnected_ns'] < 30 * SECOND):
        raise ValueError('fault outage interval differed')
    for slot in slots:
        key = slot['sequence'], slot['signed_observed_ns']
        start = down['wall_ns'] + (slot['sequence'] - 2) * 5 * SECOND
        if (key not in unavailable or slot['target_ns'] != start or not start <= key[1] < start + 5 * SECOND
                or key[1] >= up['wall_ns'] or slot['state'] != 'unavailable'):
            raise ValueError('fault outage slot lacked an in-window unavailable receipt')

    def verify(raw, pin, epoch, sequence):
        envelope = json.loads(raw)
        value = authentic(envelope, feed_public, domain=DOMAIN)
        if (canonical(envelope).decode() != raw or digest(envelope) != pin
                or (value['owner_id'], value['system_id'], value['source_id']) != identity
                or value['binding_sha256'] != binding or (value['epoch'], value['sequence']) != (epoch, sequence)):
            raise ValueError('persisted fault receipt differs')
        return value

    expected = {
        'duplicate': ([(1, 1)], (1, 1, None), 0),
        'reorder': ([(1, 1), (1, 2), (1, 3), (2, 1)], (2, 1, None), 0),
        'conflict': ([(1, 1)], (1, 1, 'conflicting'), 1),
        'disconnect': ([(1, n) for n in (1, 2, 3, 4, 6, 7, 8)] + [(2, 1)], (2, 1, None), 0),
        'clock': ([(1, 1), (2, 1)], (2, 1, None), 0),
        'capacity': ([(1, n) for n in range(1, MAX_RECORDS + 1)], (1, MAX_RECORDS, 'capacity'), 0),
    }
    verified = 0
    for name, (positions, head, conflicts) in expected.items():
        with closing(sqlite3.connect((root / f'{name}.sqlite').as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('PRAGMA query_only=ON')
            actual_head = db.execute('SELECT epoch,sequence,issue FROM head').fetchall()
            rows = db.execute('SELECT epoch,sequence,envelope,digest FROM observation ORDER BY epoch,sequence').fetchall()
            actual_conflicts = db.execute('SELECT epoch,sequence,envelope,digest FROM conflict').fetchall()
        if actual_head != [head] or [(epoch, sequence) for epoch, sequence, _, _ in rows] != positions \
                or len(actual_conflicts) != conflicts:
            raise ValueError('persisted fault journal positions differ')
        for epoch, sequence, raw, pin in rows + actual_conflicts:
            value = verify(raw, pin, epoch, sequence)
            if name == 'capacity' and sequence > 1:
                if value['state'] != 'unavailable' or value['evidence_sha256'] is not None:
                    raise ValueError('seeded pressure record claimed a native observation')
            elif pin not in retained:
                raise ValueError('persisted fault receipt lacks retained input')
            verified += 1
    return verified
