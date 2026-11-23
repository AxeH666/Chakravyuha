"""Check the externally pinned demonstration packet before allocating a case fixture."""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import time

from chakravyuh import runtime
from chakravyuh.backup_store import write
from chakravyuh.frozen_fixture import INPUTS, PIN, require


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_files(root, entries):
    for name, expected in entries.items():
        path = root / name
        require(path.resolve().is_relative_to(root.resolve()) and
                not Path(name).is_absolute() and '..' not in Path(name).parts and
                digest(path) == expected, 'input differs: ' + name)


def host():
    desktop = json.loads(runtime.run('docker', 'info', '--format',
        '{"os":{{json .OperatingSystem}},"architecture":{{json .Architecture}},'
        '"cgroup_version":{{json .CgroupVersion}},"vcpu":{{json .NCPU}},"mem_bytes":{{json .MemTotal}}}'))
    browsers = runtime.ROOT / '.local/playwright-browsers'
    chrome = browsers / 'chromium-1248/chrome-linux64/chrome'
    shell = browsers / 'chromium_headless_shell-1248/chrome-headless-shell-linux64/chrome-headless-shell'
    desktop.update(kernel=runtime.run('uname', '-r'), engine=runtime.run('docker','version','--format','{{.Server.Version}}'),
                   compose=runtime.run('docker','compose','version','--short'),
                   python=runtime.run(str(runtime.ROOT/'.venv/bin/python'), '--version'),
                   playwright=importlib.metadata.version('playwright'), browser=runtime.run(str(chrome),'--version'),
                   browser_revision='1248', browser_binary_sha256=digest(chrome), headless_shell_binary_sha256=digest(shell))
    return desktop


def source_identity():
    require(not runtime.run('git', 'status', '--porcelain', '--untracked-files=no'), 'tracked source is dirty')
    return runtime.run('git', 'rev-parse', 'HEAD', 'HEAD^{tree}').splitlines()


def open_packet(packet, pin, receipt):
    require(digest(packet) == pin, 'approved packet digest mismatch')
    files = json.loads(packet.read_bytes())['sha256']
    require('inputs.json' in files, 'packet omits inputs')
    check_files(packet.parent, files)
    inputs = json.loads((packet.parent/'inputs.json').read_bytes())
    source, tree = source_identity()
    require([source, tree] == [inputs['source'], inputs['tree']], 'candidate differs')
    check_files(runtime.ROOT, inputs['declared_files'])
    require(host() == inputs['host'], 'host differs')
    images = inputs['image_ids']
    actual = runtime.run('docker','image','inspect','--format','{{.Id}}', *images).splitlines()
    require(actual == list(images.values()), 'cached images differ')
    write(receipt, dict(version=1, source=source, tree=tree, packet_sha256=pin,
                        inputs_sha256=files['inputs.json'], boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                        completed_ns=time.monotonic_ns()))
    return digest(receipt)


def before_bootstrap():
    """Return the pre-existing receipt pin for a scheduled fixture (including restores)."""
    path = os.environ.get(INPUTS)
    scheduled = 'CHAKRA_FROZEN_CASE' in os.environ or 'CHAKRA_FROZEN_INCIDENT' in os.environ
    if not path and PIN not in os.environ and not scheduled:
        return None
    require(path, 'scheduled fixture is missing its inventory')
    inventory = Path(path).read_bytes()
    inventory_pin = hashlib.sha256(inventory).hexdigest()
    require(inventory_pin == os.environ.get(PIN), 'inventory digest mismatch')
    inputs = json.loads(inventory)
    if not scheduled and not inputs.get('require_case_preflight'):
        return None
    require(os.environ.get('CHAKRA_FROZEN_CASE') and os.environ.get('CHAKRA_FROZEN_INCIDENT'),
            'case and incident required before setup')
    from chakravyuh.attempt_proof import case_identity
    case_identity()
    receipt = os.environ.get('CHAKRA_FROZEN_PREFLIGHT')
    pin = os.environ.get('CHAKRA_FROZEN_PREFLIGHT_SHA256')
    require(receipt and pin, 'prospective preflight receipt required')
    raw = Path(receipt).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, 'preflight receipt digest mismatch')
    result = json.loads(raw)
    source, tree = source_identity()
    require(result.get('version') == 1 and result.get('inputs_sha256') == inventory_pin and
            [result.get('source'), result.get('tree')] == [source, tree] == [inputs['source'],inputs['tree']]
            and result.get('packet_sha256') == os.environ.get('CHAKRA_FROZEN_PACKET_SHA256')
            and isinstance(result.get('packet_sha256'), str) and len(result['packet_sha256']) == 64
            and result.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            and type(result.get('completed_ns')) is int and 0 < result['completed_ns'] <= time.monotonic_ns(),
            'preflight receipt belongs to a different run environment')
    check_files(runtime.ROOT, inputs['declared_files'])
    return pin


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('packet', type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    print(open_packet(args.packet, args.sha256, args.receipt))
