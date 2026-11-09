"""Store a dedicated DRONA credential locally; never enables or calls a provider."""
import argparse
import getpass
import os
import re
import sys
import warnings

from chakravyuh import backup_store as files, runtime


def directory():
    base = runtime.ROOT / ".local"
    base.mkdir(mode=0o700, exist_ok=True)
    info = base.lstat()
    if base.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise runtime.RuntimeFailure("unsafe local storage")
    root = base / "drona"
    root.mkdir(mode=0o700, exist_ok=True)
    return files.private(root, directory=True)


PROVIDERS = {"fireworks": "Fireworks", "openrouter": "OpenRouter", "sarvam": "Sarvam AI"}


def read_key(read_secret=getpass.getpass, provider="fireworks"):
    # Refuse getpass's fallback to echoed stdin, including noninteractive use.
    if provider not in PROVIDERS:
        raise runtime.RuntimeFailure("unsupported provider")
    if not sys.stdin.isatty():
        raise runtime.RuntimeFailure("interactive terminal required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        key = read_secret(f"Paste the dedicated DRONA {PROVIDERS[provider]} key (hidden): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.~+/-]{16,510}={0,2}", key):
        raise runtime.RuntimeFailure("invalid credential format")
    return key.encode("ascii")


def store_key(read_secret=getpass.getpass, provider="fireworks"):
    if provider not in PROVIDERS:
        raise runtime.RuntimeFailure("unsupported provider")
    root = directory()
    target = root / (provider + "-api-key")
    if target.exists() or target.is_symlink():
        raise runtime.RuntimeFailure("credential already exists; refusing overwrite")
    key = read_key(read_secret, provider)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key)
        stream.flush()
        os.fsync(stream.fileno())
    files.sync_directory(root)
    return files.private(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["store-key", "replace-key", "remove-rejected-key", "check"])
    parser.add_argument("--provider", choices=sorted(PROVIDERS), default="fireworks")
    args = parser.parse_args()
    try:
        if args.command in ("replace-key", "remove-rejected-key") and args.provider != "fireworks":
            raise runtime.RuntimeFailure(
                "key recovery is implemented only for the historical Fireworks key")
        if args.command == "remove-rejected-key":
            from chakravyuh.drona_auth_recovery import remove_rejected_key
            remove_rejected_key(directory())
            print("Rejected local key removed; signed failure and budget retained. No provider call made.")
        elif args.command in ("store-key", "replace-key"):
            if args.command == "replace-key":
                from chakravyuh.drona_auth_recovery import replace_key
                target = replace_key(directory())
            else:
                target = store_key(provider=args.provider)
            print(f"Dedicated DRONA key stored privately at {target}. No provider call made.")
        else:
            target = directory() / (args.provider + "-api-key")
            files.private(target)
            if not 16 <= target.stat().st_size <= 512:
                raise runtime.RuntimeFailure("invalid credential size")
            print(f"Dedicated DRONA {PROVIDERS[args.provider]} key file exists with private ownership/modes. Contents not displayed; provider validity NOT TESTED.")
        return 0
    except (OSError, ValueError, runtime.RuntimeFailure, getpass.GetPassWarning, EOFError):
        print("Credential setup unavailable: check the private path, terminal and existing file. No key displayed; no provider call made.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
