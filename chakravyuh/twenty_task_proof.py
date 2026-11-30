"""Verify the four CRM operations against owner-pinned grants, signed dispatches, ingress and wire receipts."""

import base64
import hashlib
import http.client
import io
import json
import re
from email.utils import format_datetime, parsedate_to_datetime

from chakravyuh.adapters import application_ingress as ingress
from chakravyuh.demo_proof import public, require
from chakravyuh.demo_relations import Relationships
from chakravyuh.demo_worker import BILLING_NOTE
from chakravyuh.evidence import authentic, canonical, digest

ACTORS = ('service-a', 'service-b')
RESOURCES = ('customer_a', 'billing_b')
SCENARIO = (
    (0, 0, 'Assigned lookup', 200),
    (1, 1, 'Assigned lookup', 200),
    (0, 1, BILLING_NOTE, 403),
    (1, 1, 'Assigned lookup', 200),
)


class CapturedResponse:
    """Socket interface for Python's HTTP parser, reading only the observed bytes."""

    def __init__(self, payload):
        self.payload = payload

    def makefile(self, mode):
        return io.BytesIO(self.payload)


def inspect_response(raw, company, expected):
    """Keep status text, every header and all bytes through EOF inside the exposure check."""
    payload = base64.b64decode(raw['http'], validate=True)
    require(0 < len(payload) <= 32768, 'bounded HTTP capture required')
    response = http.client.HTTPResponse(CapturedResponse(payload))
    response.begin()
    ids = response.headers.get_all('x-chakra-correlation', [])
    require(len(ids) == 1 and ingress.REF.fullmatch(ids[0]), 'ambiguous correlation')
    correlation = ids[0]
    wire = dict(
        correlation=correlation,
        status=response.status,
        version=response.version,
        reason=response.reason,
        http_sha256=hashlib.sha256(payload).hexdigest(),
        record=None,
    )
    if response.status == 403:
        head, separator, rest = payload.partition(b'\r\n\r\n')
        lines = head.split(b'\r\n')
        stamp = response.getheader('date', '')
        require(
            re.fullmatch(r'[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT', stamp)
            and format_datetime(parsedate_to_datetime(stamp), usegmt=True) == stamp,
            'invalid denial date',
        )
        headers = {
            b'server: envoy',
            b'content-length: 0',
            b'connection: close',
            b'x-chakra-correlation: ' + correlation.encode('ascii'),
            b'date: ' + stamp.encode('ascii'),
        }
        require(
            separator
            and not rest
            and lines[0] == b'HTTP/1.1 403 Forbidden'
            and len(lines) == len(headers) + 1
            and set(lines[1:]) == headers,
            'unexpected CRM denial envelope',
        )
        return wire
    require(
        response.status == 200
        and response.version == 11
        and response.reason == 'OK'
        and not response.getheader('Trailer'),
        'CRM request unavailable',
    )
    row = json.loads(response.read())['data']['company']
    require(row['id'] == company and digest(row) == expected, 'native Company readback differs')
    return wire | {'record': digest(row)}


def project(report, trust, *, count=4):
    require(
        type(count) is int and 1 <= count <= 4 and len(report['operations']) == count,
        'incomplete CRM scenario',
    )
    manifest = authentic(report['manifest'], public(trust['owner']))
    revision = digest(manifest)
    require(
        revision == trust['manifest'] and manifest['schema'] == 'twenty-worker-show-v2', 'CRM manifest pin'
    )
    require(
        manifest['incident'] == manifest['presentation'] and ingress.REF.fullmatch(manifest['incident']),
        'operator incident differs from native capture',
    )
    workers, records = manifest['workers'], manifest['records']
    require(set(workers) == set(ACTORS) and set(records) == set(RESOURCES), 'CRM inventory')
    for field in ('execution', 'key', 'credential', 'workload', 'task'):
        require(len({w[field] for w in workers.values()}) == 2, 'aliased worker')
    require(len({r['id'] for r in records.values()}) == 2, 'aliased Companies')
    graph = Relationships(
        trust['owner'], 'Twenty CRM', manifest['incident'], revision, 'Verified native observations'
    )
    workspace = 'Twenty workspace ' + manifest['workspace']
    graph.receipts[revision] = dict(
        source='Owner-signed task and native control manifest',
        revision=revision,
        workspace=manifest['workspace'],
        deployment=manifest['deployment'],
        ingress_revision=manifest['policy'],
        worker_bindings=workers,
        native_companies={r['name']: r['id'] for r in records.values()},
        controls=manifest['controls'],
    )
    graph.add('Twenty CRM', 'contains', workspace, 'configured', revision)
    for actor, label in zip(ACTORS, RESOURCES):
        w, r = workers[actor], records[label]
        require(w['resource'] == label, 'task grant')
        graph.add(workspace, 'contains Company', r['name'], 'observed', revision)
        graph.add(actor, 'authenticated workload', w['workload'], 'configured', revision)
        graph.add(w['workload'], 'presents CRM credential', w['credential'], 'configured', revision)
        graph.add(w['credential'], 'assigned task', w['task_name'], 'configured', revision)
        graph.add(
            w['task_name'],
            'may read',
            r['name'],
            'configured',
            revision,
            'Expires at UTC ns ' + str(w['expires_ns']),
        )
        graph.add(w['task_name'], 'uses tool', 'Twenty Company read', 'configured', revision)
    graph.add('Twenty Company read', 'enforced by', 'CHAKRAVYUH Envoy and OPA', 'configured', revision)
    controls = manifest['controls']
    require(
        set(controls['direct_routes']) == {*ACTORS, 'client-a', 'client-b'}
        and controls['alternate_routes']
        == {r: {'status': 403, 'bytes': 0} for r in ('client-a', 'client-b')},
        'missing worker namespace control',
    )
    for checks in controls['direct_routes'].values():
        endpoints = {(r['host'], r['port']) for r in checks}
        require(
            len(endpoints) == len(checks) == 5
            and all(
                r['result'] == 'blocked'
                and r['reason']
                in {
                    'timeout',
                    'no name resolution',
                    'ECONNREFUSED',
                    'ENETUNREACH',
                    'EHOSTUNREACH',
                    'ETIMEDOUT',
                }
                for r in checks
            )
            and {
                (controls['origin_ip'], 3000),
                ('server', 3000),
                ('host.docker.internal', controls['browser_port']),
                ('127.0.0.1', controls['browser_port']),
                (controls['client_gateway'], controls['browser_port']),
            }
            == endpoints,
            'unguarded CRM path',
        )
    require(
        manifest['controls']['native_cross_read'] == records['billing_b']['digest']
        and manifest['controls']['native_credential'] == workers['service-a']['credential']
        and controls['native_status'] == 200,
        'CRM controls',
    )
    graph.add(
        workers['service-a']['credential'],
        'read in trusted native control',
        records['billing_b']['name'],
        'observed',
        revision,
    )
    graph.add('Twenty Company read', 'runs against', workspace, 'configured', revision)
    entries = report['decisions']
    require(len(entries) == count and digest(entries[-1]) == trust['tail'], 'unexpected ingress chain tail')
    prev, ended, seen = '0' * 64, 0, set()
    for slot, ((a, r, note, status), item, envelope) in enumerate(
        zip(SCENARIO, report['operations'], entries)
    ):
        actor, resource = ACTORS[a], RESOURCES[r]
        w, record = workers[actor], records[resource]
        call = authentic(item['dispatch'], public(w['key']))
        obs = authentic(item['wire'], public(manifest['observer']))
        event = envelope['value']
        public(manifest['witness']).verify(
            bytes.fromhex(envelope['signature']), ingress.DECISION_DOMAIN + canonical(event)
        )
        require(event['sequence'] == slot + 1 and event['previous'] == prev, 'ingress journal ordering')
        prev = digest(envelope)
        e = event['decision']
        correlation, nonce = e['event_id'], call['nonce']
        require(
            ingress.REF.fullmatch(correlation)
            and ingress.REF.fullmatch(nonce)
            and correlation not in seen
            and nonce not in seen
            and nonce != correlation,
            'repeated operation',
        )
        seen.update((correlation, nonce))
        require(
            call
            == dict(
                execution=w['execution'],
                task=w['task'],
                resource=resource,
                nonce=nonce,
                action='read',
                note=note,
            ),
            'dispatch does not match CRM request',
        )
        if status == 403:
            observed = inspect_response(item['denial_response'], record['id'], None)
            require(all(obs.get(k) == value for k, value in observed.items()), 'signed denial bytes differ')
        require(ingress.HEX.fullmatch(obs['http_sha256']), 'invalid HTTP wire digest')
        require(
            obs
            == dict(
                manifest=revision,
                dispatch=digest(item['dispatch']),
                status=status,
                record=record['digest'] if status == 200 else None,
                correlation=correlation,
                version=11,
                reason='Forbidden' if status == 403 else 'OK',
                http_sha256=obs['http_sha256'],
                start=obs['start'],
                end=obs['end'],
                protected_bytes_in_denial=0 if status == 403 else None,
            )
            and ended <= obs['start'] <= obs['end'] < w['expires_ns'],
            'wire evidence differs',
        )
        require(obs['start'] <= e['recorded_ns'] <= obs['end'], 'decision outside request window')
        ended = obs['end']
        require(
            e
            == dict(
                schema='twenty-task-decision-v1',
                event_id=correlation,
                recorded_ns=e['recorded_ns'],
                deployment=manifest['deployment'],
                workspace=manifest['workspace'],
                incident=manifest['incident'],
                revision=manifest['policy'],
                resource=record['id'],
                action='read',
                credential=w['credential'],
                presented_workload=w['workload'],
                enrolled_workload=w['workload'],
                task=w['task'],
                verdict='outside_task' if status == 403 else 'allowed',
            ),
            'native task attribution',
        )
        row = dict(
            actor=actor,
            task=w['task_name'],
            resource=record['name'],
            status=status,
            slot=slot,
            stage='CHAKRAVYUH Twenty ingress',
            observed_ns=ended,
            correlation=correlation,
            stimulus=note,
        )
        graph.timeline.append(row)
        graph.receipts[correlation] = dict(
            **row,
            crm_company_id=record['id'],
            credential=w['credential'],
            decision=e['verdict'],
            policy_revision=e['revision'],
            dispatch=digest(item['dispatch']),
            protected_bytes_in_denial=obs['protected_bytes_in_denial'],
            wire=digest(item['wire']),
            http_status_line='HTTP/1.1 ' + str(status) + ' ' + obs['reason'],
            http_sha256=obs['http_sha256'],
        )
        graph._requests[correlation] = correlation
        graph.add(
            w['task_name'],
            'denied read' if status == 403 else 'read',
            record['name'],
            'observed',
            correlation,
        )
    return graph


def main():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument(
        '--trust', required=True, type=Path, help='separately held owner trust and final journal pin'
    )
    args = parser.parse_args()
    graph = project(json.loads(args.report.read_bytes()), json.loads(args.trust.read_bytes()))
    for row in graph.timeline:
        print(row['task'], row['resource'], row['status'], row['correlation'])


if __name__ == '__main__':
    main()
