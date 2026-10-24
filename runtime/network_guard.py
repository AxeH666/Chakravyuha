"""Trusted namespace guard. No network listener, credentials or Docker socket."""

import argparse
import json
import subprocess
import time

QUARANTINE = '''table inet chakra_escape {
 chain input {
  type filter hook input priority -150; policy drop;
  meta l4proto tcp counter reject with tcp reset
  counter reject with icmpx type admin-prohibited
 }
 chain output {
  type filter hook output priority -150; policy drop;
  meta l4proto tcp counter reject with tcp reset
  counter reject with icmpx type admin-prohibited
 }
 chain forward {
  type filter hook forward priority -150; policy drop;
  counter drop
 }
}
'''


def snapshot():
    result = subprocess.run(['nft', '-j', 'list', 'table', 'inet', 'chakra_escape'],
                            capture_output=True, check=True, timeout=3)
    return json.loads(result.stdout)


def check():
    value = snapshot()
    chains = [item['chain'] for item in value['nftables'] if 'chain' in item]
    if len(chains) != 3 or {c['name'] for c in chains} != {'input', 'output', 'forward'}:
        raise ValueError('guard chains missing')
    if any(c['family'] != 'inet' or c['table'] != 'chakra_escape' or c['type'] != 'filter'
           or c['hook'] != c['name'] or c['prio'] != -150 or c['policy'] != 'drop' for c in chains):
        raise ValueError('guard chain policy invalid')
    return value


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('serve', 'check', 'snapshot'))
    args = parser.parse_args()
    if args.command == 'serve':
        # The guarded workload is never started before a verified policy exists.
        # This table belongs solely to this private network namespace. Do not
        # flush the ruleset or modify Docker-owned host/NAT tables.
        present = subprocess.run(['nft', 'list', 'table', 'inet', 'chakra_escape'],
                                 capture_output=True, timeout=3).returncode == 0
        rules = ('delete table inet chakra_escape\n' if present else '') + QUARANTINE
        subprocess.run(['nft', '-f', '-'], input=rules.encode(), check=True, timeout=3)
        check()
        while True: time.sleep(1)
    elif args.command == 'check':
        check()
    else:
        print(json.dumps(snapshot()))
