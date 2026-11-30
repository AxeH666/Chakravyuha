"""Owner-built Envoy configuration for the private Twenty read boundary."""

from tools.qualify_twenty_principals import identifier


def tls(name):
    return {
        'tls_params': {
            'tls_minimum_protocol_version': 'TLSv1_3',
            'tls_maximum_protocol_version': 'TLSv1_3',
            'signature_algorithms': ['ed25519', 'ecdsa_secp256r1_sha256', 'rsa_pss_rsae_sha256'],
        },
        'tls_certificates': [{
            'certificate_chain': {'filename': f'/run/keys/{name}.crt'},
            'private_key': {'filename': f'/run/keys/{name}.key'},
        }],
        'validation_context': {'trusted_ca': {'filename': '/run/keys/ca.crt'}},
    }


def cluster(name, host, port):
    return {
        'name': name, 'type': 'STRICT_DNS', 'dns_lookup_family': 'V4_ONLY',
        'connect_timeout': '0.8s',
        'load_assignment': {'cluster_name': name, 'endpoints': [{'lb_endpoints': [{
            'endpoint': {'address': {'socket_address': {'address': host, 'port_value': port}}},
        }]}]},
    }


def envoy_config(company_id, origin_host, *, second_company=None):
    route = '/rest/companies/' + identifier(company_id)
    decision = {
        '@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz',
        'failure_mode_allow': False,
        'status_on_error': {'code': 'ServiceUnavailable'},
        'http_service': {
            'server_uri': {'uri': 'https://authorizer:8443', 'cluster': 'authorizer',
                           'timeout': '1.4s'},
            'path_prefix': '/check',
            'authorization_request': {'allowed_headers': {'patterns': [
                {'exact': 'authorization'}, {'exact': 'x-forwarded-client-cert'},
            ]}},
            'authorization_response': {'allowed_client_headers': {'patterns': [
                {'exact': 'x-chakra-correlation'},
            ]}},
        },
    }
    manager = {
        '@type': ('type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.'
                  'v3.HttpConnectionManager'),
        'stat_prefix': 'twenty_ingress',
        'normalize_path': False, 'merge_slashes': False,
        'path_with_escaped_slashes_action': 'REJECT_REQUEST',
        'request_timeout': '3s', 'stream_idle_timeout': '3s',
        'max_request_headers_kb': 8,
        'common_http_protocol_options': {'headers_with_underscores_action': 'REJECT_REQUEST'},
        'forward_client_cert_details': 'SANITIZE_SET',
        'route_config': {
            'name': 'company_read',
            'virtual_hosts': [{
                'name': 'owned_twenty',
                'domains': ['edge', 'edge:8443'],
                'routes': [
                    {'match': {'path': route, 'headers': [
                        {'name': ':method', 'string_match': {'exact': 'GET'}},
                    ]}, 'route': {'cluster': 'origin', 'host_rewrite_literal': origin_host,
                                  'timeout': '2s'},
                     'request_headers_to_remove': ['x-forwarded-client-cert',
                                                   'x-forwarded-host', 'x-chakra-correlation']},
                    {'match': {'prefix': '/'}, 'direct_response': {'status': 403}},
                ],
            }],
        },
        'http_filters': [
            {'name': 'envoy.filters.http.ext_authz', 'typed_config': decision},
            {'name': 'envoy.filters.http.router', 'typed_config': {
                '@type': 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router',
            }},
        ],
    }

    if second_company is not None:
        from copy import deepcopy
        routes = manager['route_config']['virtual_hosts'][0]['routes']
        second = deepcopy(routes[0])
        second['match']['path'] = '/rest/companies/' + identifier(second_company)
        routes.insert(1, second)
        decision['http_service']['authorization_response']['allowed_client_headers_on_success'] = {
            'patterns': [{'exact': 'x-chakra-correlation'}],
        }

    upstream_tls = tls('edge')
    upstream_tls['validation_context']['match_typed_subject_alt_names'] = [
        {'san_type': 'DNS', 'matcher': {'exact': 'authorizer'}},
    ]
    authorizer = cluster('authorizer', 'authorizer', 8443)
    authorizer['transport_socket'] = {'name': 'envoy.transport_sockets.tls', 'typed_config': {
        '@type': 'type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext',
        'sni': 'authorizer', 'common_tls_context': upstream_tls,
    }}

    listener = {
        'name': 'twenty_edge', 'address': {'socket_address': {'address': '0.0.0.0', 'port_value': 8443}},
        'filter_chains': [{
            'transport_socket': {'name': 'envoy.transport_sockets.tls', 'typed_config': {
                '@type': ('type.googleapis.com/envoy.extensions.transport_sockets.tls.'
                          'v3.DownstreamTlsContext'),
                'common_tls_context': tls('edge'), 'require_client_certificate': True,
            }},
            'filters': [{'name': 'envoy.filters.network.http_connection_manager',
                         'typed_config': manager}],
        }],
    }
    return {'static_resources': {'listeners': [listener],
                                 'clusters': [authorizer, cluster('origin', 'server', 3000)]}}
