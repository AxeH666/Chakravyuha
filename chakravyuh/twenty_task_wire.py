"""Read one Twenty resource from a credential-isolated transport. Output goes only to the owner observer."""

import base64
import errno
import socket
import http.client
import json
from pathlib import Path
import sys
from uuid import UUID

from chakravyuh.authorization import tls_context


def route_observation(host, port):
    """An owner probe in the actual namespace; unexpected local errors invalidate the check."""
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return dict(host=host, port=port, result='reachable')
    except TimeoutError:
        reason = 'timeout'
    except socket.gaierror as error:
        if host not in {'server', 'host.docker.internal'} or error.errno not in {
            socket.EAI_AGAIN,
            socket.EAI_NONAME,
        }:
            raise
        reason = 'no name resolution'
    except OSError as error:
        if error.errno not in {errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT}:
            raise
        reason = errno.errorcode[error.errno]
    return dict(host=host, port=port, result='blocked', reason=reason)


def main():
    if sys.argv[1] == '--route':
        print(json.dumps(route_observation(sys.argv[2], int(sys.argv[3]))))
        return
    company = str(UUID(sys.argv[1]))
    (token,) = json.loads(Path('/run/client.json').read_bytes())['tokens'].values()
    connection = http.client.HTTPSConnection(
        'edge', 8443, context=tls_context('/run/keys', 'client'), timeout=4
    )
    try:
        connection.request(
            'GET', '/rest/companies/' + company, headers={'Authorization': 'Bearer ' + token}
        )
        response = connection.getresponse()
        body = response.read(16385)
        if len(body) > 16384 or response.getheader('Trailer') is not None:
            raise ValueError('unbounded response')
        print(
            json.dumps(
                dict(
                    status=response.status,
                    headers=response.getheaders(),
                    body=base64.b64encode(body).decode(),
                )
            )
        )
    finally:
        connection.close()


if __name__ == '__main__':
    main()
