"""Passively time a newly published verified event in the local acceptance browser."""
import argparse
import base64
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import expect, sync_playwright

from chakravyuh import runtime
from chakravyuh.evidence import canonical
from chakravyuh.threat_radar import RadarJournal, VISIBILITY_DOMAIN


def measure(launch, observer_pin, timeout_s, result):
    metadata = json.loads(launch.read_bytes())
    endpoint = urlsplit(metadata['endpoint'])
    if endpoint.scheme != 'https' or endpoint.hostname not in ('localhost', '127.0.0.1'):
        raise ValueError('loopback HTTPS viewer required')
    incident = metadata['incident']
    if not re.fullmatch('[0-9a-f]{32}', incident):
        raise ValueError('invalid incident')
    source = runtime.run('git', 'rev-parse', 'HEAD')
    public = Path(metadata['public_key'])
    key_bytes = public.read_bytes()
    if hashlib.sha256(key_bytes).hexdigest() != observer_pin:
        raise ValueError('observer pin mismatch')
    capture, checkpoint = Path(metadata['evidence']), Path(metadata['checkpoint'])
    def journal():
        stream = RadarJournal.replay(capture, public, checkpoint)
        if stream.incident != incident or stream.public_key.public_bytes_raw() != key_bytes:
            raise ValueError('capture incident mismatch')
        return stream

    cert = x509.load_pem_x509_certificate((Path(metadata['ca']).parent/'server.crt').read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=['--ignore-certificate-errors-spki-list='+fingerprint])
        if browser.version != '156.0.8078.4':
            raise ValueError('browser pin mismatch')
        page = browser.new_page(viewport={'width':1920,'height':1080}, reduced_motion='reduce')
        page.goto(metadata['endpoint'])
        page.locator('#access-token').fill(Path(metadata['credentials']).read_text().strip())
        page.locator('#connect-form button').click()
        expect(page.locator('#connection')).to_have_text('Authenticated · viewer')
        armed = time.monotonic_ns()
        if journal().snapshot():
            raise ValueError('arm the browser before the first observation')
        print('Browser armed', flush=True)
        marker = page.locator(f'.threat-marker[data-state="verified"][data-incident="{incident}"]'
                              f'[data-source-revision="{source}"][data-available-ns]').first
        expect(marker).to_be_in_viewport(timeout=timeout_s * 1000)
        expect(marker).to_be_visible(timeout=5000)
        seen = time.monotonic_ns()
        sample = marker.evaluate('(element) => ({...element.dataset})')
        released = int(sample['availableNs'])
        elapsed = seen - released
        result.update(incident=incident, attempt_id=sample['attemptId'], source=source,
                      evidence_id=sample['evidenceId'], available_ns=released, seen_ns=seen,
                      elapsed_ns=elapsed, observer_sha256=observer_pin)
        evidence_id = result['evidence_id']
        if not re.fullmatch('[0-9a-f]{64}', evidence_id):
            raise ValueError('invalid visible event identity')
        receipt = json.loads((capture / ('visibility-' + evidence_id + '.json')).read_bytes())
        value = receipt['value']
        Ed25519PublicKey.from_public_bytes(key_bytes).verify(
            bytes.fromhex(receipt['signature']), VISIBILITY_DOMAIN + canonical(value))
        if value != dict(available_ns=released, incident=incident, evidence_id=evidence_id,
                         attempt_id=result['attempt_id'], source_revision=source):
            raise ValueError('published observation differs from visible evidence')
        matched = [e for e in journal().view()['radar']['events']
                   if e['stage'] == 'verification' and e['outcome'] == 'verified'
                   and e['evidence_id'] == result['evidence_id']
                   and e.get('source_revision') == source and e.get('attempt_id') == result['attempt_id']]
        if len(matched) != 1 or not armed <= released <= seen or elapsed > 5_000_000_000:
            raise ValueError('source binding or five-second visibility deadline failed')
        result['result'] = 'PASS'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('launch', type=Path)
    parser.add_argument('--observer-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--wait-seconds', type=int, default=360)
    args = parser.parse_args()
    os.umask(0o077)
    result = {'result':'FAIL'}
    with args.output.open('x') as output:
        try:
            measure(args.launch, args.observer_sha256, args.wait_seconds, result)
        except Exception as error:
            result['error_type'] = type(error).__name__
        finally:
            json.dump(result, output, indent=2)
    return result['result'] != 'PASS'


if __name__ == '__main__':
    raise SystemExit(main())
