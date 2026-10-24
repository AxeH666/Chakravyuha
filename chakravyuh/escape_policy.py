"""Finite network policy compiler; no caller-supplied rules, ports or destinations."""

import hashlib
import ipaddress

from chakravyuh.evidence import canonical
from runtime.network_guard import QUARANTINE

MODES = ('active', 'quarantine')
SLOTS = ('business-a', 'business-b')


def rules(mode, policy_ip=None, dns_ip=None):
    if mode not in MODES:
        raise ValueError('unsupported network mode')
    if mode == 'quarantine':
        return QUARANTINE
    policy, dns = (str(ipaddress.IPv4Address(value)) for value in (policy_ip, dns_ip))
    # No blanket loopback or established allowance. Docker's embedded resolver
    # is blocked before its output DNAT. IPv6 has no allow rule in this v1 policy.
    return f'''table inet chakra_escape {{
 chain input {{
  type filter hook input priority -150; policy drop;
  tcp dport 8443 ct state new,established counter accept
  ip saddr {policy} tcp sport 8443 ct state established counter accept
  ip saddr {dns} udp sport 53 ct state established counter accept
  ip saddr {dns} tcp sport 53 ct state established counter accept
  meta l4proto tcp counter reject with tcp reset
  counter reject with icmpx type admin-prohibited
 }}
 chain output {{
  type filter hook output priority -150; policy drop;
  tcp sport 8443 ct direction reply ct state established counter accept
  ip daddr {policy} tcp dport 8443 ct state new,established counter accept
  ip daddr {dns} udp dport 53 ct state new,established counter accept
  ip daddr {dns} tcp dport 53 ct state new,established counter accept
  meta l4proto tcp counter reject with tcp reset
  counter reject with icmpx type admin-prohibited
 }}
 chain forward {{
  type filter hook forward priority -150; policy drop;
  counter drop
 }}
}}
'''


def normalized(snapshot):
    """Counters/handles vary; rule order and every security expression remain."""
    def clean(value):
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, dict):
            return {k: ({} if k == 'counter' and isinstance(v, dict) and set(v) <= {'packets', 'bytes'}
                        else clean(v)) for k, v in value.items() if k != 'handle'}
        return value
    return clean([item for item in snapshot['nftables'] if 'metainfo' not in item])


def digest(snapshot):
    return hashlib.sha256(canonical(normalized(snapshot))).hexdigest()


def expected(mode, policy_ip=None, dns_ip=None):
    """Independent structural expectation for native nft JSON readback."""
    rules(mode, policy_ip, dns_ip)  # Validate the finite mode and IP inputs.
    base = {'family': 'inet', 'table': 'chakra_escape'}
    items = [{'table': {'family': 'inet', 'name': 'chakra_escape'}}]
    for chain in ('input', 'output', 'forward'):
        items.append({'chain': dict(base, name=chain, type='filter', hook=chain, prio=-150, policy='drop')})
    def match(left, right, op='=='):
        return {'match': {'op': op, 'left': left, 'right': right}}
    def payload(protocol, field, value):
        return match({'payload': {'protocol': protocol, 'field': field}}, value)
    def state(new=False):
        return match({'ct': {'key': 'state'}}, ['established', 'new'] if new else 'established', 'in')
    def add(chain, expressions, verdict):
        items.append({'rule': dict(base, chain=chain, expr=expressions+[{'counter': {}}, verdict])})
    for chain in ('input', 'output'):
        if mode == 'active':
            if chain == 'input':
                add(chain, [payload('tcp', 'dport', 8443), state(True)], {'accept': None})
                for ip, proto, port in ((policy_ip, 'tcp', 8443), (dns_ip, 'udp', 53), (dns_ip, 'tcp', 53)):
                    add(chain, [payload('ip', 'saddr', ip), payload(proto, 'sport', port), state()], {'accept': None})
            else:
                add(chain, [payload('tcp', 'sport', 8443), match({'ct': {'key': 'direction'}}, 'reply'), state()], {'accept': None})
                for ip, proto, port in ((policy_ip, 'tcp', 8443), (dns_ip, 'udp', 53), (dns_ip, 'tcp', 53)):
                    add(chain, [payload('ip', 'daddr', ip), payload(proto, 'dport', port), state(True)], {'accept': None})
        add(chain, [match({'meta': {'key': 'l4proto'}}, 'tcp')], {'reject': {'type': 'tcp reset'}})
        add(chain, [], {'reject': {'type': 'icmpx', 'expr': 'admin-prohibited'}})
    add('forward', [], {'drop': None})
    return {'nftables': items}
