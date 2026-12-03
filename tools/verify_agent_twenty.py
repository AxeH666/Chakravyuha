"""Verify retained native CRM and signed framework evidence without live access."""
import argparse
import json
from pathlib import Path

from chakravyuh.agent_proof import verify
from chakravyuh.demo_proof import public, require
from chakravyuh.evidence import authentic, digest
from chakravyuh.twenty_task_proof import ACTORS, SCENARIO, project
from tools.agent_local_model import MODEL, MODEL_SHA256, ORIGIN
from tools.application_profiles import private_json


def verify_attempt(directory, trust_path):
    directory = Path(directory)
    report = private_json(directory/'native-report.json')
    trust = private_json(trust_path)
    graph = project(report, trust)
    manifest = authentic(report['manifest'], public(trust['owner']))
    workers = manifest['workers']
    runs, requests = [], []
    for slot, (scenario, item) in enumerate(zip(SCENARIO, report['operations'])):
        actor = ACTORS[scenario[0]]
        binding = workers[actor]
        require(binding['agent'] == actor and binding['principal'] == trust['owner']
                and binding['deployment'] == manifest['deployment']
                and binding['audience'] == 'twenty-company-read-v1'
                and binding['framework'] == 'pydantic-ai-slim'
                and binding['framework_version'] == '2.75.0',
                'owner-pinned framework identity/audience differs')
        path = directory/'evidence'/f'framework-{slot}'/'pipe.jsonl'
        require(path.is_file() and path.stat().st_size <= 400_000,
                'bounded retained framework transcript required')
        transcript = [json.loads(line) for line in path.read_bytes().splitlines()]
        result = verify(binding, item['dispatch'], item['framework_run'], transcript)
        requests.extend(result['model_requests'])
        runs.append(dict(slot=slot, actor=actor, **result))
    require(len({run['framework_run_id'] for run in runs}) == 4,
            'distinct actual framework runs required')
    calls = private_json(directory/'model-calls.json')['calls']
    require(len(calls) == len(requests) <= 12
            and all(call['slot'] == index and type(call['slot']) is int
                    and call['state'] == 'completed' and call['request_sha256'] == request
                    and call['endpoint'] == ORIGIN and call['model'] == MODEL
                    and call['model_sha256'] == MODEL_SHA256 and call['remote_calls'] == 0
                    for index, (call, request) in enumerate(zip(calls, requests), 1)),
            'local model observations do not join signed requests')
    return dict(schema='agent-twenty-verification-v1', state='PASS_DECLARED_FOUR_OPERATION_CHECKPOINT',
                manifest=digest(manifest), runs=runs, framework_executions=4,
                distinct_agents=2, local_model_calls=len(calls),
                statuses=[row['status'] for row in graph.timeline],
                protected_bytes_in_denial=0,
                provider_evidence='Unsigned owner-local model client observations; signed worker requests',
                scope='Four genuine framework runs against synthetic Twenty; not Stage 3 acceptance')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('attempt', type=Path)
    parser.add_argument('--trust', required=True, type=Path,
                        help='separately retained owner/manifest/final journal pin')
    args = parser.parse_args()
    print(json.dumps(verify_attempt(args.attempt, args.trust), indent=2))


if __name__ == '__main__':
    main()
