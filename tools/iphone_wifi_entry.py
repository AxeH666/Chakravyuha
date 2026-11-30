"""Entry point of the iPhone's local, configured wireless preflight archive."""

from contextlib import redirect_stdout
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import zipfile

from android_wifi_check import iphone_preflight, private_address


def main():
    with zipfile.ZipFile(sys.argv[0]) as bundle:
        target = json.loads(bundle.read("oppo.json"))
    with tempfile.NamedTemporaryFile(mode="w+", dir=Path.cwd(), delete=False,
                                     prefix="chakra-iphone-", suffix=".jsonl") as log:
        print("Checking the oppo. Leave this app open.", flush=True)
        print(json.dumps({"started_utc": datetime.now(timezone.utc).isoformat(),
                          "test": "public-wireless-preflight"}), file=log, flush=True)
        with redirect_stdout(log):
            passed = iphone_preflight(private_address(target["address"]), target["pin"])
        log.seek(0)
        rows = [json.loads(line) for line in log][1:]
    for row in rows:
        print(row["slot"], row["case"], row.get("status", row.get("error")), row.get("response_bytes", "unknown"), "bytes")
    print("Wireless checks:", "PASS" if passed else "INCOMPLETE")
    print("Receipt:", Path(log.name).name)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
