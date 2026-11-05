"""Integer monetary reservations, independent of untrusted model content.

Reservations are never refunded. Token-priced receipts are provider claims, not
an invoice. The input-token ceiling is a declared tokenizer/template assumption;
violations halt future calls rather than silently revising the approved budget.
"""
from chakravyuh.drona import DronaError

FIELDS = {'limit_nano_usd', 'reservation_nano_usd', 'input_token_ceiling',
          'input_nano_usd_per_token', 'cached_nano_usd_per_token',
          'output_nano_usd_per_token', 'rate_source'}


def validate(policy, config):
    if not isinstance(policy, dict) or set(policy) != FIELDS:
        raise DronaError('explicit currency policy required')
    for name in FIELDS - {'rate_source'}:
        if type(policy[name]) is not int or not 0 < policy[name] <= 10**12:
            raise DronaError('invalid integer currency policy')
    if (not isinstance(policy['rate_source'], str) or not 1 <= len(policy['rate_source']) <= 512
            or policy['cached_nano_usd_per_token'] > policy['input_nano_usd_per_token']
            or policy['input_token_ceiling'] < config['max_input_bytes']
            or policy['input_token_ceiling'] > 10**7
            or policy['reservation_nano_usd'] > policy['limit_nano_usd']
            or policy['reservation_nano_usd'] < policy['input_token_ceiling'] * policy['input_nano_usd_per_token']
                + config['max_output_tokens'] * policy['output_nano_usd_per_token']):
        raise DronaError('currency reservation does not cover declared bounds')
    return dict(policy)


def request_options(config):
    """Approved options plus a bounded provider-specific output control.

    OpenRouter/DeepSeek was spending the full completion budget on reasoning
    and truncating the JSON. Its model metadata advertises non-mandatory
    reasoning with `none` support. The unified `reasoning: {effort: none}`
    option is a bounded output control; it does not change the model, endpoint
    or ceiling.
    """
    options = dict(config.get('request_options', {}))
    if config.get('provider') == 'openrouter':
        if 'reasoning_effort' in options:
            raise DronaError('conflicting reasoning options for OpenRouter')
        options.setdefault('reasoning', {'effort': 'none'})
    return options


def validate_request(value, config):
    options = request_options(config)
    expected = {'model', 'messages', 'max_tokens', 'stream', 'n'} | set(options)
    if (not isinstance(value, dict) or set(value) != expected or value['model'] != config['model']
            or value['max_tokens'] != config['max_output_tokens'] or value['stream'] is not False
            or type(value['n']) is not int or value['n'] != 1
            or any(value[k] != v for k, v in options.items())):
        raise DronaError('request differs from approved cost configuration')
    messages = value['messages']
    if (not isinstance(messages, list) or len(messages) != 2
            or any(not isinstance(m, dict) or set(m) != {'role', 'content'}
                   or m['role'] != role or not isinstance(m['content'], str)
                   for m, role in zip(messages, ('system', 'user')))):
        raise DronaError('currency bound requires exactly two plain text messages')


def receipt(usage, config):
    policy = config['cost_policy']
    result = {'reservation_nano_usd': policy['reservation_nano_usd'], 'reservation_refunded': False,
              'provider_reported_cost_nano_usd': None, 'billing_verified': False,
              'status': 'UNKNOWN', 'halt_reason': None}
    if usage.get('status') == 'INVALID':
        return dict(result, status='INVALID', halt_reason='invalid_provider_usage')
    if usage.get('status') != 'PROVIDER_REPORTED': return result
    cost = ((usage['prompt_tokens'] - usage['cached_tokens']) * policy['input_nano_usd_per_token']
            + usage['cached_tokens'] * policy['cached_nano_usd_per_token']
            + usage['completion_tokens'] * policy['output_nano_usd_per_token'])
    violation = (usage['prompt_tokens'] > policy['input_token_ceiling']
                 or usage['completion_tokens'] > config['max_output_tokens']
                 or cost > policy['reservation_nano_usd'])
    return dict(result, status='PROVIDER_REPORTED', provider_reported_cost_nano_usd=cost,
                halt_reason='provider_exceeded_declared_bounds' if violation else None)
