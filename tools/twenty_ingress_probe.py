"""Run a bounded receipt probe inside a single role's owned lab container."""

import argparse
import http.client
import json
from pathlib import Path
import socket
import ssl
import time

from chakravyuh.authorization import tls_context


def run(arguments, profile):
    mode = arguments.mode
    if mode == 'reachable':
        host, port = arguments.destination, arguments.port
        try:
            with socket.create_connection((host, port), timeout=1):
                return {'reachable': True}
        except OSError as error:
            return {'reachable': False, 'error': type(error).__name__}
    headers = {'Content-Type': 'application/json'}
    key = profile['tokens'].get(arguments.credential)
    if key:
        headers['Authorization'] = f'Bearer {key}'
    if arguments.forged_certificate:
        headers['X-Forwarded-Client-Cert'] = 'Hash=' + arguments.forged_certificate
        headers['X-Chakra-Correlation'] = 'f' * 32
    if arguments.ambiguous:
        headers['authorization'] = headers.get('Authorization', 'Invalid')
    if mode == 'edge':
        if arguments.no_certificate:
            context = ssl.create_default_context(cafile='/run/keys/ca.crt')
        else:
            context = tls_context('/run/keys', 'client')
        connection = http.client.HTTPSConnection('edge', 8443, context=context, timeout=3)
    else:
        headers['Host'] = profile['origin_host']
        connection = http.client.HTTPConnection('server', 3000, timeout=3)
    started = time.monotonic_ns()
    try:
        connection.request(arguments.method, arguments.path, headers=headers, body=arguments.body)
        response = connection.getresponse()
        raw = response.read(16385)
        if len(raw) > 16384:
            raise ValueError('unexpected probe response bound')
        try:
            data = json.loads(raw).get('data') or {}
        except (AttributeError, ValueError):
            data = {}
        row = data.get('company') or data.get('createCompany')
        company = profile['company']
        return {
            'status': response.status,
            'correlation': response.getheader('X-Chakra-Correlation'),
            'observed_ns': time.time_ns(),
            'body_bytes': len(raw),
            'has_business_data': bool(data),
            'exact_company': isinstance(row, dict) and row.get('id') == company['id']
            and row.get('name') == company['name'],
            'elapsed_ms': (time.monotonic_ns() - started) / 1e6,
        }
    except OSError as error:
        return {'status': None, 'transport_error': type(error).__name__}
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('edge', 'native', 'reachable'))
    parser.add_argument('path', nargs='?')
    parser.add_argument('--credential', default='absent')
    parser.add_argument('--method', default='GET')
    parser.add_argument('--body')
    parser.add_argument('--forged-certificate')
    parser.add_argument('--ambiguous', action='store_true')
    parser.add_argument('--no-certificate', action='store_true')
    parser.add_argument('--destination')
    parser.add_argument('--port', type=int)
    arguments = parser.parse_args()
    profile = json.loads(Path('/run/client.json').read_bytes())
    print(json.dumps(run(arguments, profile)))


if __name__ == '__main__':
    main()
