"""Package only the named iPhone's credentials into an owner-private client archive."""

import argparse
import json
from pathlib import Path
import re
import zipfile

from tools.android_wifi_check import private_address


def prepare(output, material, address):
    config = dict(line.split('=', 1) for line in (material / 'demo.properties').read_text().splitlines())
    for field in ('tls', 'binding', 'policy_revision', 'file'):
        if not re.fullmatch('[a-f0-9]{64}', config[field]):
            raise ValueError('Invalid public named-client binding')
    target = dict(address=private_address(address), pin=config['tls'], binding=config['binding'],
                  policy_revision=config['policy_revision'], file_sha256=config['file'])
    # Exclusive creation prevents replacement of another client's retained archive.
    with open(output, 'xb') as file:
        Path(output).chmod(0o600)
        with zipfile.ZipFile(file, 'w') as bundle:
            for module in ('android_wifi_check', 'android_file_wire'):
                bundle.write(Path(__file__).with_name(module + '.py'), module + '.py')
            bundle.write(Path(__file__).with_name('iphone_file_entry.py'), '__main__.py')
            for name in ('cert.pem', 'key.pem'):
                bundle.write(material / 'iphone' / name, name)
            bundle.writestr('oppo.json', json.dumps(target))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--material', type=Path, required=True)
    parser.add_argument('--address', required=True)
    args = parser.parse_args()
    prepare(args.output, args.material, args.address)
