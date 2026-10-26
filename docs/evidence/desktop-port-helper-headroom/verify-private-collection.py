"""Verify retained helper probe collections without rerunning their effects."""
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from chakravyuh import backup_store as files, runtime
from chakravyuh.evidence import canonical

p = Path(sys.argv[1]).absolute()
assert p.parent == runtime.ROOT / '.local/stabilization-20261026'
key = Ed25519PublicKey.from_public_bytes((p / 'signing.pub').read_bytes())

def verify(name, domain):
    envelope = json.loads((p / name).read_bytes())
    key.verify(bytes.fromhex(envelope['signature']), domain + canonical(envelope['value']))
    return envelope['value']

plan = verify('plan.json', b'CHAKRAVYUH-HELPER-REGRESSIONS-PLAN-v1\0')
manifest = verify('manifest.json', b'CHAKRAVYUH-HELPER-REGRESSION-COLLECTION-v1\0')
assert manifest['plan_sha256'] == hashlib.sha256((p / 'plan.json').read_bytes()).hexdigest()
assert [r['module'] for r in manifest['rows']] == plan['modules']
summary = []
for row in manifest['rows']:
    assert verify(row['module'] + '.json', b'CHAKRAVYUH-HELPER-REGRESSION-v1\0') == row
    evidence = Path(row['directory'])
    assert evidence.parent == Path('/home/axehe/chakravyuha-pr42/.local')
    for name, record in row['artifacts'].items():
        assert Path(name).name == name
        raw = (evidence / name).read_bytes()
        assert len(raw) == record['bytes'] and hashlib.sha256(raw).hexdigest() == record['sha256']
    native = json.loads((evidence / 'stdout').read_bytes())
    assert native['checks'] == row['checks'] and native['component_result'] == row['component_result']
    assert native['source_inputs']
    for name, digest in native['source_inputs'].items():
        actual = subprocess.check_output(['git', 'show', plan['source_revision'] + ':' + name])
        assert hashlib.sha256(actual).hexdigest() == digest
    for fixture in row['cleanup_observations']:
        instance = fixture['instance']
        assert len(instance) == 32 and all(c in '0123456789abcdef' for c in instance)
        for kind in ['container', 'network']:
            assert not runtime.run('docker', kind, 'ls', '-aq' if kind == 'container' else '-q',
                                   '--filter', 'label=io.chakravyuh.instance=' + instance)
    assert row['source_unchanged'] and row['cleanup_verified'] and row['cleanup_observations']
    summary.append({name: row[name] for name in
                    ['module', 'component_result', 'exit_code', 'cleanup_verified', 'source_inputs_verified']}
                   | {'passed_checks': sum(v is True for v in row['checks'].values()),
                      'failed_checks': [n for n, v in row['checks'].items() if v is not True]})
out = {'source_revision': plan['source_revision'], 'rows': summary,
       'signatures_and_artifact_hashes_verified': True, 'cleanup_rechecked': True,
       'manifest_sha256': hashlib.sha256((p / 'manifest.json').read_bytes()).hexdigest(),
       'checked_ns': time.time_ns(),
       'verifier_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
       'scope': 'Local embedded signatures/source/artifact integrity and exact-owned cleanup; not independent custody or formal benchmark'}
files.write(p / 'verification-reproducible.json', out)
print(json.dumps(out))
