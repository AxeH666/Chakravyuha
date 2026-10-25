"""Read-only DRONA analysis. Offline unless an approved live config is explicit."""
import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from chakravyuh import backup_store as files, evidence, router, router_lab, runtime, trap_registry
from chakravyuh.drona import Drona, DronaError, Source, decode
from chakravyuh.drona_transport import Budget, ChatCompletions, load_configuration
from chakravyuh.response_broker import DOMAIN as BROKER_DOMAIN
from chakravyuh.treasury import EVENT_DOMAIN

DOMAINS = {"treasury_events": EVENT_DOMAIN, "broker": BROKER_DOMAIN, "evidence": evidence.DOMAIN,
           "router_decisions": router_lab.DOMAIN, "router_transitions": router.DOMAIN, "runtime": trap_registry.DOMAIN}


def sources(path):
    value = decode(files.private(Path(path).absolute()).read_bytes(), 8192)
    if not isinstance(value, dict) or not 1 <= len(value) <= 16: raise DronaError("bounded owner source registry required")
    result = {}
    for name, row in value.items():
        if (not isinstance(name, str) or not 1 <= len(name) <= 64 or not isinstance(row, dict)
                or set(row) != {"public_key", "domain", "layer"} or not isinstance(row["domain"], str)
                or row["domain"] not in DOMAINS or type(row["layer"]) is not int or not 1 <= row["layer"] <= 7):
            raise DronaError("source registry invalid")
        result[name] = Source(Ed25519PublicKey.from_public_bytes(bytes.fromhex(row["public_key"])), DOMAINS[row["domain"]], row["layer"])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, required=True, help="owner-private public-key/layer registry")
    parser.add_argument("--observations", type=Path, required=True, help="bounded signed observation batch")
    parser.add_argument("--live-config", type=Path, help="explicit PA-01-approved private provider configuration")
    args = parser.parse_args(); budget = None
    try:
        registry = sources(args.sources)
        if args.observations.stat().st_size > 262144: raise DronaError("batch file bound")
        batch = decode(args.observations.read_bytes(), 262144)
        if args.live_config:
            config = load_configuration(args.live_config.absolute())
            # One owner-custodied budget, not a caller-selected new counter.
            budget = Budget(runtime.ROOT / ".local" / "drona" / "usage.sqlite", config)
            adapter = Drona(registry, transport=ChatCompletions(config, budget), provider=config["provider"], model=config["model"])
        else: adapter = Drona(registry)
        result = adapter.analyze(batch)
        print(json.dumps(result))
        return int(result["status"] == "analysis_unavailable")
    except (DronaError, ValueError, TypeError, KeyError, OSError, runtime.RuntimeFailure):
        print('{"status":"unavailable","reason":"configuration or input unverified; no action authorized"}')
        return 1
    finally:
        if budget: budget.close()


if __name__ == "__main__": raise SystemExit(main())
