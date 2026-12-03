"""Read-only qualification prerequisite; never substitutes for live authority checks."""
from hashlib import sha256
import math
from pathlib import Path
import time

from chakravyuh.decision_log import _decode,_private
from chakravyuh.response_broker import BrokerDenied


def preflight(path,now_ns=time.time_ns):
    path=_private(Path(path))
    if path.stat().st_size>16384:raise BrokerDenied('bounded passive preflight required')
    value=_decode(path.read_bytes())
    elapsed=value.get('elapsed_seconds')
    if (value.get('result')!='PASS' or value.get('requested_seconds')!=300
            or type(elapsed) not in (int,float) or not math.isfinite(elapsed) or not 300<=elapsed<=3600
            or type(value.get('samples')) is not int or value['samples']<2500
            or value.get('failure') is not None or value.get('phone_calls') is not False
            or not 0<=now_ns()-path.stat().st_mtime_ns<=600_000_000_000):
        raise BrokerDenied('successful recent five-minute continuity preflight required; no phone call')
    return sha256(path.read_bytes()).hexdigest()
