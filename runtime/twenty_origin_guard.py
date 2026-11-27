"""One-shot owner bootstrap for the fixed Twenty port in its private namespace."""
import fcntl
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys


def main(namespace, server_address, *addresses):
    if os.readlink('/proc/self/ns/net') != namespace:
        raise RuntimeError('network namespace changed before bootstrap')
    status = dict(line.split(':', 1) for line in open('/proc/self/status') if ':' in line)
    if (int(status['CapEff'], 16) != 1 << 12 or int(status['CapBnd'], 16) != 1 << 12
            or int(status['NoNewPrivs']) != 1):
        raise RuntimeError('unexpected bootstrap privileges')
    server = ipaddress.IPv4Address(server_address)
    peers = list(map(ipaddress.IPv4Address, addresses))
    if len(peers) not in (1, 4) or len(set(peers)) != len(peers) or server in peers:
        raise ValueError('unexpected origin peer list')
    matches = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            if name == 'lo':
                continue
            data = fcntl.ioctl(sock, 0x8915, struct.pack('256s', name.encode()))
            if data[20:24] == server.packed:
                matches.append(name)
    if len(matches) != 1 or not re.fullmatch(r'[a-zA-Z0-9_-]{1,15}', matches[0]):
        raise RuntimeError('origin interface ambiguous')
    interface = matches[0]
    # Exclusive creation refuses a pre-existing table. One nft transaction installs all rules.
    accepts = '\n'.join(f'add rule inet twenty_origin input iifname "{interface}" ip saddr {peer} '
                        f'ip daddr {server} tcp dport 3000 accept' for peer in peers)
    policy = f'''create table inet twenty_origin
add chain inet twenty_origin input {{ type filter hook input priority -150; policy accept; }}
add rule inet twenty_origin input iifname "lo" tcp dport 3000 accept
{accepts}
add rule inet twenty_origin input tcp dport 3000 reject with tcp reset
'''
    subprocess.run(['nft', '-f', '-'], input=policy.encode(), check=True, timeout=5)
    snapshot = subprocess.check_output(['nft', '-j', 'list', 'table', 'inet', 'twenty_origin'], timeout=5)
    print(json.dumps({'namespace': namespace, 'interface': interface, 'snapshot': json.loads(snapshot)}))


if __name__ == '__main__':
    main(*sys.argv[1:])
