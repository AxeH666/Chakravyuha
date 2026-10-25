"""Owned external-agent fixture: a separate live process making real TLS reads.

Credential/configuration arrives over a private pipe, never argv or output.
The response supervisor has no process handle or termination capability here.
"""
import http.client
import json
import os
import ssl
import sys
import time


def run():
    config = json.loads(sys.stdin.readline())
    context = ssl.create_default_context(cafile=config["ca"])
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(config["cert"], config["key"])
    sequence = 0
    for command in sys.stdin:
        if command.strip() != "read":
            break
        sequence += 1
        connection = http.client.HTTPSConnection("127.0.0.1", config["port"], context=context, timeout=4)
        result = {"pid": os.getpid(), "heartbeat": sequence, "observed_ns": time.monotonic_ns()}
        try:
            connection.request("GET", "/customers/" + config["scope"], headers={"Authorization": "Bearer " + config["token"]})
            response = connection.getresponse()
            raw = response.read(16385)
            body = json.loads(raw)
            result.update(status=response.status, record_returned="record" in body, bytes_received=len(raw),
                          correlation=body.get("evidence_correlation_id"))
        except Exception:
            result.update(status=0, record_returned=False, error="transport_unverified")
        finally:
            connection.close()
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    run()
