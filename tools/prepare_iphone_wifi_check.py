"""Package the reviewed client and the owner-verified OPPO address/pin for the iPhone."""

import argparse
import json
from pathlib import Path
import re
import zipfile

from tools.android_wifi_check import private_address


def prepare(output, address, pin):
    config = {"address": private_address(address), "pin": pin}
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("Expected the full independently verified OPPO certificate SHA-256.")
    with zipfile.ZipFile(output, "x") as bundle:
        bundle.write(Path(__file__).with_name("android_wifi_check.py"), "android_wifi_check.py")
        bundle.write(Path(__file__).with_name("iphone_wifi_entry.py"), "__main__.py")
        bundle.writestr("oppo.json", json.dumps(config))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--address", required=True)
    parser.add_argument("--tls-pin", required=True)
    args = parser.parse_args()
    prepare(args.output, args.address, args.tls_pin)
