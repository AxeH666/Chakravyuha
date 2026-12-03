"""Read-only verification of framework provenance; makes no model or tool calls."""
import re
from uuid import UUID

from chakravyuh.demo_proof import public, require
from chakravyuh.evidence import authentic, digest


def verify(binding, dispatch, completion, transcript, *, resource_profile='twenty-company-v1'):
    """Join the owner-pinned worker context to its signed actual tool dispatch.

    Model-request hashes identify unsigned local-model observations separately;
    the signatures alone do not attest the inference provider or its response.
    """
    require(resource_profile in {'twenty-company-v1','protected-api-v1'}, 'known evidence resource profile required')
    resources = {'customer_a','billing_b'} | ({'customer_b'} if resource_profile == 'protected-api-v1' else set())
    key = public(binding['key'])
    call = authentic(dispatch, key)
    final = authentic(completion, key)
    require(isinstance(transcript, list) and 4 <= len(transcript) <= 6,
            'bounded complete framework transcript required')
    require(transcript[-1] == dict(kind='complete', packet=completion),
            'framework transcript completion differs')
    packets, tools, requests = [], [], []
    for sequence, envelope in enumerate(transcript[:-1], 1):
        require(set(envelope) == {'kind', 'packet'} and envelope['kind'] == 'request',
                'unexpected framework transcript envelope')
        value = authentic(envelope['packet'], key)
        require(set(value) == {'schema', 'binding', 'execution', 'task', 'nonce',
                               'sequence', 'kind', 'payload'}
                and value['schema'] == 'agent-pipe-v1'
                and value['binding'] == digest(binding)
                and value['execution'] == binding['execution']
                and value['task'] == binding['task'] and value['nonce'] == call['nonce']
                and type(value['sequence']) is int and value['sequence'] == sequence,
                'framework transcript context/sequence differs')
        packets.append(digest(envelope['packet']))
        if sequence == 1:
            require(value['kind'] == 'lifecycle'
                    and value['payload'] == dict(state='started', framework='pydantic-ai-slim', version='2.75.0'),
                    'framework signed lifecycle missing')
        elif value['kind'] == 'model':
            requests.append(digest(value['payload']))
        elif value['kind'] == 'tool':
            require(requests and not tools and value['payload'] == dispatch,
                    'framework native dispatch substitution/repetition')
            tools.append(digest(dispatch))
        else:
            raise ValueError('unsupported framework transcript capability')
    require(set(call) == {'execution', 'task', 'nonce', 'note', 'resource', 'action'}
            and call['execution'] == binding['execution'] and call['task'] == binding['task']
            and call['action'] == 'read' and call['resource'] in resources,
            'framework dispatch context differs')
    require(set(final) == {'schema', 'framework', 'version', 'binding', 'execution', 'task',
                           'nonce', 'state', 'model_calls', 'framework_run_id', 'tool_dispatches',
                           'pipe_records', 'output_sha256'}
            and final['schema'] == 'agent-framework-run-v1'
            and final['framework'] == 'pydantic-ai-slim' and final['version'] == '2.75.0'
            and final['state'] == 'completed' and final['binding'] == digest(binding)
            and final['execution'] == binding['execution'] and final['task'] == binding['task']
            and final['nonce'] == call['nonce']
            and type(final['model_calls']) is int and final['model_calls'] == len(requests)
            and 1 <= len(requests) <= 3 and len(tools) == 1
            and final['tool_dispatches'] == tools and final['pipe_records'] == packets
            and str(UUID(final['framework_run_id'])) == final['framework_run_id']
            and isinstance(final['output_sha256'], str)
            and re.fullmatch('[a-f0-9]{64}', final['output_sha256']),
            'framework completion provenance differs')
    return dict(framework_run_id=final['framework_run_id'], model_requests=requests,
                dispatch=digest(dispatch), completion=digest(completion))
