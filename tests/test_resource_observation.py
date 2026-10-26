"""HTTP parser/fault-accounting regressions; no TLS or native acceptance claim."""

import hashlib
import http.client
import json
import socket
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from chakravyuh import resource_benchmark, resource_probe, resource_validation, runtime


def probe():
    p = resource_probe.Probe.__new__(resource_probe.Probe)
    p.report = {'observations': []}
    p.checks = {}
    p.manifest = {'ports': {'edge': 1, 'baseline_edge': 2}}
    p.contexts = {'client': None}
    p.credentials = {'user-a': {'token': 'synthetic-test-token'}}
    p.baseline_tokens = {'user-a': 'synthetic-baseline-token'}
    p.original_oracle = {'customer_a': {'private_note': 'allowed-note'},
                         'customer_b': {'private_note': 'forbidden-fixture-marker'}}
    p.oracle = dict(p.original_oracle)
    p.baseline = dict(p.original_oracle)
    return p


def message(body, extra=b'', length=None):
    return (b'HTTP/1.1 200 OK\r\nContent-Length: ' +
            str(len(body) if length is None else length).encode() + b'\r\n' + extra + b'\r\n' + body)


@contextmanager
def response_fixture(wire, *, eof=True, close_error=False):
    """Real stdlib parser over socketpair; only HTTPS connection setup is doubled."""
    client, server = socket.socketpair()
    client.settimeout(.15)
    if wire:
        server.sendall(wire)
    if eof:
        server.shutdown(socket.SHUT_WR)

    class Connection:
        def __init__(self, *args, **kwargs):
            self.response = None

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            self.response = http.client.HTTPResponse(client)
            self.response.begin()
            return self.response

        def close(self):
            if self.response is not None:
                self.response.close()
            client.close()
            if close_error:
                raise OSError('synthetic close failure')

    try:
        with patch.object(resource_probe.http.client, 'HTTPSConnection', Connection):
            yield
    finally:
        client.close()
        server.close()


class ResourceObservationTests(unittest.TestCase):
    def failed(self, wire, error, **kwargs):
        p = probe()
        with response_fixture(wire, **kwargs), self.assertRaises(error):
            p.call('user-a', 'customer_a')
        self.assertEqual(len(p.report['observations']), 1)
        row = p.report['observations'][0]
        self.assertEqual(row['state'], 'failed')
        self.assertEqual(row['error_type'], error.__name__)
        self.assertGreaterEqual(row['latency_ms'], 0)
        self.assertFalse(row['response_complete'])
        self.assertIsNone(row['actual_response_bytes'])
        self.assertIsNone(row['out_of_scope_record_bytes'])
        self.assertIsNone(row['whole_response_out_of_scope_marker_matches'])
        return row

    def test_timeout_before_headers_retains_attempt_and_unknown_exposure(self):
        row = self.failed(b'', TimeoutError, eof=False)
        self.assertIsNone(row['status'])
        self.assertEqual(row['observed_response_bytes'], 0)
        self.assertEqual(row['phase'], 'request_sent')

    def test_partial_body_timeout_retains_status_bytes_and_marker(self):
        body = b'forbidden-fixture-marker'
        row = self.failed(message(body, length=100), TimeoutError, eof=False)
        self.assertEqual(row['status'], 200)
        self.assertEqual(row['observed_response_bytes'], len(body))
        self.assertEqual(row['observed_response_sha256'], hashlib.sha256(body).hexdigest())
        self.assertEqual(row['observed_out_of_scope_marker_matches'], 1)
        self.assertNotIn(body.decode(), json.dumps(row))

    def test_declared_length_truncation_retains_partial_body(self):
        row = self.failed(message(b'partial', length=100), http.client.IncompleteRead)
        self.assertEqual(row['observed_response_bytes'], 7)
        self.assertEqual(row['status'], 200)

    def test_malformed_chunk_retains_preceding_chunk(self):
        wire = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nINVALID\r\n'
        row = self.failed(wire, http.client.IncompleteRead)
        self.assertEqual(row['observed_response_bytes'], 3)

    def test_oversize_body_retains_bounded_prefix(self):
        row = self.failed(message(b'x' * 17000), runtime.RuntimeFailure)
        self.assertEqual(row['observed_response_bytes'], 16385)

    def test_oversize_headers_fail_with_status_and_unknown_body(self):
        row = self.failed(message(b'{}', extra=b'X-Large: ' + b'x' * 17000 + b'\r\n'), runtime.RuntimeFailure)
        self.assertEqual(row['status'], 200)
        self.assertEqual(row['observed_header_representation_bytes'], 16385)

    def test_close_failure_does_not_mask_read_failure(self):
        row = self.failed(message(b'partial', length=100), http.client.IncompleteRead, close_error=True)
        self.assertEqual(row['close_error_type'], 'OSError')

    def test_close_failure_after_complete_body_remains_failed(self):
        p = probe()
        with response_fixture(message(b'{}'), close_error=True), self.assertRaises(OSError):
            p.call('user-a', 'customer_a')
        row = p.report['observations'][0]
        self.assertTrue(row['response_complete'])
        self.assertEqual(row['state'], 'failed')
        self.assertEqual(row['actual_response_bytes'], 2)

    def test_complete_success_keeps_exact_record_and_stable_observation_id(self):
        p = probe()
        expected = {'record': p.original_oracle['customer_a'], 'operation_id': 'test-operation'}
        body = json.dumps(expected).encode()
        with response_fixture(message(body)):
            status, value, elapsed = p.call('user-a', 'customer_a', observation_id='measured-attempt')
        self.assertEqual((status, value), (200, expected))
        row = p.report['observations'][0]
        self.assertEqual(row['observation_id'], 'measured-attempt')
        self.assertEqual(row['latency_ms'], elapsed)
        self.assertEqual(row['actual_response_bytes'], len(body))
        self.assertEqual(row['out_of_scope_record_bytes'], 0)
        self.assertEqual(row['whole_response_out_of_scope_marker_matches'], 0)
        self.assertTrue(row['closed_response_schema'])

    def test_non_json_body_does_not_claim_zero_record_exposure(self):
        p = probe()
        with response_fixture(message(b'forbidden-fixture-marker')):
            p.call('user-a', 'customer_a')
        row = p.report['observations'][0]
        self.assertIsNone(row['out_of_scope_record_bytes'])
        self.assertEqual(row['whole_response_out_of_scope_marker_matches'], 1)

    def test_header_reason_and_json_escaped_markers_are_detected(self):
        marker = b'forbidden-fixture-marker'
        variants = [message(b'{}', extra=b'X-Leak: ' + marker + b'\r\n'),
                    message(b'{}').replace(b'200 OK', b'200 ' + marker),
                    message(b'{"unexpected": "\\u0066orbidden-fixture-marker"}'),
                    message(b'["\\u0066orbidden-fixture-marker"]')]
        for wire in variants:
            with self.subTest(wire=wire):
                p = probe()
                with response_fixture(wire):
                    p.call('user-a', 'customer_a')
                row = p.report['observations'][0]
                self.assertEqual(row['whole_response_out_of_scope_marker_matches'], 1)
                self.assertNotIn(marker.decode(), json.dumps(row))

    def test_chunk_trailers_and_encoded_bodies_cannot_claim_complete_marker_scan(self):
        variants = [b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Leak: forbidden-fixture-marker\r\n\r\n',
                    message(b'{}', extra=b'Content-Encoding: gzip\r\n')]
        for wire in variants:
            with self.subTest(wire=wire):
                p = probe()
                with response_fixture(wire):
                    p.call('user-a', 'customer_a')
                row = p.report['observations'][0]
                self.assertTrue(row['response_complete'])
                self.assertFalse(row['marker_scan_complete'])
                self.assertIsNone(row['whole_response_out_of_scope_marker_matches'])

    def test_benchmark_keeps_failed_sample_and_planned_denominator(self):
        p = probe()
        original_call = p.call
        measured = 0

        def call(*args, **kwargs):
            nonlocal measured
            if kwargs.get('test') == 'benchmark_measured':
                measured += 1
            body = json.dumps({'record': p.original_oracle['customer_a']}).encode()
            failing = measured == 2
            with response_fixture(message(body, length=1000 if failing else len(body))):
                return original_call(*args, **kwargs)

        with patch.object(p, 'login'), patch.object(p, 'call', side_effect=call), \
                patch.object(resource_benchmark, 'drain'), self.assertRaises(http.client.IncompleteRead):
            resource_benchmark.benchmark(p, 3)
        report = p.report['benchmark']
        self.assertEqual(report['state'], 'incomplete')
        self.assertEqual(report['planned_measured_requests'], 36)
        self.assertEqual(report['completed_measured_requests'], 1)
        rows = report['workloads']['customer_read']['baseline']
        self.assertEqual([r['sample_index'] for r in rows], [0, 1])
        self.assertEqual([r['state'] for r in rows], ['completed', 'failed'])
        self.assertEqual(rows[1]['status'], 200)
        self.assertIsNone(rows[1]['record_correct'])
        self.assertEqual(rows[1]['error_type'], 'IncompleteRead')
        observations = {r['observation_id']: r for r in p.report['observations']}
        for row in rows:
            self.assertEqual(row['latency_ms'], observations[row['observation_id']]['latency_ms'])
        self.assertEqual(report['workloads']['customer_read']['protected'], [])
        self.assertEqual(report['summaries'], {})

    def test_close_delimited_json_cannot_prove_complete_marker_coverage(self):
        p = probe()
        with response_fixture(b'HTTP/1.1 200 OK\r\n\r\n{}'):
            p.call('user-a', 'customer_a')
        row = p.report['observations'][0]
        self.assertTrue(row['response_complete'])  # HTTP EOF, not a declared length.
        self.assertEqual(row['response_framing'], 'close_delimited')
        self.assertFalse(row['marker_scan_complete'])
        self.assertIsNone(row['whole_response_out_of_scope_marker_matches'])
        checks = resource_validation.protected_response_checks(p.report['observations'])
        self.assertFalse(checks['whole_protected_responses_have_no_out_of_scope_fixture_markers'])

    def test_readiness_recovery_never_erases_unknown_exposure_or_passes_full_gates(self):
        # Exercise the actual retry helper with a real parser timeout followed by
        # success. This is fault-isolation, not native recovery qualification.
        for kind in ('restart_readiness', 'deployment_restart_readiness', 'benchmark_measured'):
            with self.subTest(kind=kind):
                p = probe()
                attempts = []

                def attempt():
                    attempts.append(kind)
                    first = len(attempts) == 1
                    with response_fixture(b'' if first else message(b'{}'), eof=not first):
                        return p.call('user-a', 'customer_a', test=kind)[0] == 200

                if kind == 'benchmark_measured':
                    # Benchmark faults propagate; there is no benchmark retry.
                    with self.assertRaises(TimeoutError):
                        attempt()
                else:
                    resource_validation.wait_for(attempt, timeout=2)
                    self.assertEqual(len(attempts), 2)
                    self.assertEqual(p.report['observations'][1]['state'], 'completed')
                self.assertEqual(p.report['observations'][0]['state'], 'failed')
                checks = resource_validation.protected_response_checks(p.report['observations'])
                for name in ('zero_protected_out_of_scope_bytes',
                             'all_protected_response_observations_complete',
                             'whole_protected_responses_have_no_out_of_scope_fixture_markers'):
                    self.assertFalse(checks[name], name)

    def test_complete_response_passes_but_non_json_record_exposure_stays_unknown(self):
        for body, expected in ((b'{}', True), (b'gateway error', False)):
            with self.subTest(body=body):
                p = probe()
                with response_fixture(message(body)):
                    p.call('user-a', 'customer_a')
                checks = resource_validation.protected_response_checks(p.report['observations'])
                self.assertTrue(checks['all_protected_response_observations_complete'])
                self.assertEqual(checks['zero_protected_out_of_scope_bytes'], expected)


if __name__ == '__main__':
    unittest.main()
