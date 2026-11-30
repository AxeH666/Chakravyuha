"""Verify the four CRM operations against owner-pinned grants, signed dispatches, ingress and wire receipts."""

import base64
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


def inspect_response(raw, company, expected):
    """Allow only the exact empty Envoy denial envelope; compare successful CRM data to native control."""
    body = base64.b64decode(raw['body'], validate=True)
    headers = [(k.lower(), v) for k, v in raw['headers']]
    fields = dict(headers)
    require(sum(k == 'x-chakra-correlation' for k, _ in headers) == 1, 'ambiguous correlation')
    correlation = fields['x-chakra-correlation']
    require(ingress.REF.fullmatch(correlation), 'invalid correlation')
    if raw['status'] == 403:
        require(
            not body
            and len(fields) == len(headers)
            and set(fields) == {'content-length', 'x-chakra-correlation', 'date', 'server'}
            and fields['content-length'] == '0'
            and fields['server'] == 'envoy'
            and re.fullmatch(
                r'[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT', fields['date']
            )
            and format_datetime(parsedate_to_datetime(fields['date']), usegmt=True) == fields['date'],
            'unexpected CRM denial envelope',
        )
        return correlation, None
    require(raw['status'] == 200, 'CRM request unavailable')
    row = json.loads(body)['data']['company']
    require(row['id'] == company and digest(row) == expected, 'native Company readback differs')
    return correlation, digest(row)


def project(report, trust, *, count=4):
    require(
        type(count) is int and 1 <= count <= 4 and len(report['operations']) == count,
        'incomplete CRM scenario',
    )
    manifest = authentic(report['manifest'], public(trust['owner']))
    revision = digest(manifest)
    require(
        revision == trust['manifest'] and manifest['schema'] == 'twenty-worker-show-v1', 'CRM manifest pin'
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
        require(
            obs
            == dict(
                manifest=revision,
                dispatch=digest(item['dispatch']),
                status=status,
                record=record['digest'] if status == 200 else None,
                correlation=correlation,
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
