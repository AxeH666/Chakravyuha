#!/usr/bin/env python3
"""Assemble and dispatch a DeepSeek V4.1 Flash 1017 edge-case debugging request.

Owner direction (25 October 2026): DeepSeek V4.1 Flash 1017 (Fireworks) is the
designated model for difficult bugs, concurrency failures, security failures
and edge cases. Dispatch runs as an OpenCode subagent so no API key enters
source or prompts; `--direct` calls the Fireworks API with a key from the
environment instead (never stored or logged).

The script assembles a focused debugging prompt around either an explicit file
list or a diff range, saves the request to the ignored restrictive `.local/`
storage (umask 077), and prints the dispatch call (or the model's analysis with
`--direct`).

Usage:
  .venv/bin/python tools/edge_case_debug.py --files chakravyuh/trap_lab.py,runtime/world_server.py
  .venv/bin/python tools/edge_case_debug.py --diff main..HEAD --focus concurrency,security
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import stat
import subprocess
import sys
import urllib.error
import urllib.request

HARNESS_MODEL = "fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot"
API_MODEL = "accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot"
API_URL = "https://api.fireworks.ai/inference/v1/chat/completions"
DEBUG_AGENT = "general"

FOCUSES = {
    "concurrency": "races, deadlocks, lost updates, ordering assumptions, "
                   "shared state across threads/processes, timeout vs deadline interplay",
    "security": "authorization/isolation bypasses, unverified handles, secrets "
                "leakage, fail-open paths, forged evidence, trust-boundary crossings",
    "edge-cases": "boundary values, empty/oversized inputs, partial failure and "
                  "recovery, resource exhaustion, platform-dependent behavior",
    "platform": "WSL2/Docker Desktop-specific semantics (signals to PID 1, "
                "seccomp/EPERM, bind-mount RO behavior, socket destroy), and "
                "what must be re-validated on standard Linux",
}

PROMPT_TEMPLATE = """\
You are a senior reviewer performing a focused edge-case analysis in the
CHAKRAVYUH repository at {repo}. This is a defensive cybersecurity PoC:
exactly seven functional layers, enforcement OUTSIDE the LLM, independent
verification of containment, synthetic attack surface only. Findings must
distinguish actual defects from documented bounded limitations (EA-01).

Analysis target:
{target_block}

Focus (attack these angles exhaustively):
{focus_block}

For each finding report:
- severity: BLOCKING (destroys core function or a security boundary) /
  NON-BLOCKING / OBSERVATION
- exact location (file:line) and the concrete triggering scenario (inputs,
  interleavings, platform preconditions)
- why existing checks/tests miss it
- a minimal fix direction (do not rewrite the component)

Read the listed files in full before reporting. If a suspected failure depends
on host platform behavior (WSL2/Docker Desktop), label it PLATFORM-DEPENDENT and
state what standard-Linux evidence would decide it. Do not start containers or
make network calls; read-only analysis only.
"""


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def restrict(path: pathlib.Path) -> None:
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


# Pattern-based pre-dispatch guard (best effort, not a redaction engine).
SECRET_PATTERNS = (
    "-----BEGIN ",
    "ghp_", "gho_", "github_pat_", "AKIA", "ASIA",
    "sk-", "sk_", "xoxb-", "xoxp-", "hvs.",
    "password=", "passwd=", " Authorization: Bearer ",
)


def scan_prompt(prompt: str) -> list:
    return [pattern for pattern in SECRET_PATTERNS if pattern in prompt]


def direct_call(prompt: str, api_key: str) -> dict:
    payload = json.dumps({
        "model": API_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 8192,
        "temperature": 0.2,
    }).encode()
    request = urllib.request.Request(
        API_URL,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            body = json.load(response)
    except urllib.error.HTTPError as error:
        sys.exit(f"API call failed: HTTP {error.code}: {error.read().decode()[:400]}")
    return body


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files", default="",
                        help="comma-separated files to analyze in full")
    parser.add_argument("--diff", default="",
                        help="diff range to analyze, e.g. main..HEAD")
    parser.add_argument("--focus", default="edge-cases",
                        help="comma-separated: concurrency,security,edge-cases,platform")
    parser.add_argument("--notes", default="", help="extra context for the analyst")
    parser.add_argument("--direct", action="store_true",
                        help="call the Fireworks API directly (needs FIREWORKS_API_KEY "
                             "in the environment); default is harness subagent dispatch")
    args = parser.parse_args()

    if not args.files and not args.diff:
        sys.exit("provide --files and/or --diff")

    repo = git("rev-parse", "--show-toplevel")
    head = git("rev-parse", "HEAD")

    target_lines = []
    for item in [item for item in args.files.split(",") if item]:
        target_lines.append(f"- file (read in full): `{item}`")
    if args.diff:
        target_lines.append(f"- diff range: `git diff {args.diff}` (at head `{head[:12]}`)")
    if args.notes:
        target_lines.append(f"- notes: {args.notes}")

    unknown = [item for item in args.focus.split(",") if item and item not in FOCUSES]
    if unknown:
        sys.exit(f"unknown focus values: {', '.join(unknown)}; "
                 f"choose from {', '.join(FOCUSES)}")
    focus_block = "\n".join(f"- {key}: {FOCUSES[key]}" for key in args.focus.split(",") if key)

    prompt = PROMPT_TEMPLATE.format(repo=repo, target_block="\n".join(target_lines),
                                    focus_block=focus_block)

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    request_dir = pathlib.Path(repo) / ".local" / "debug-requests"
    request_dir.mkdir(parents=True, exist_ok=True)
    request_path = request_dir / f"edge-{stamp}.md"
    old_umask = os.umask(0o077)
    try:
        request_path.write_text(prompt)
    finally:
        os.umask(old_umask)
    restrict(request_path)

    record = {
        "head": head, "files": args.files, "diff": args.diff, "focus": args.focus,
        "model": HARNESS_MODEL, "agent": DEBUG_AGENT,
        "request_path": str(request_path),
        "transport": "direct-api" if args.direct else "harness-subagent",
        "created": datetime.datetime.now().astimezone().isoformat(),
    }
    print(json.dumps(record, indent=2))

    if args.direct:
        api_key = os.environ.get("FIREWORKS_API_KEY")
        if not api_key:
            sys.exit("FIREWORKS_API_KEY is not set in the environment; refusing "
                     "to read keys from files or prompt text.")
        hits = scan_prompt(prompt)
        if hits:
            sys.exit(f"possible secret material in the prompt ({len(hits)} pattern "
                     f"hits); refusing to send to an external API. Inspect "
                     f"{request_path} and remove the material first.")
        verdict = direct_call(prompt, api_key)
        result_path = request_path.with_suffix(".result.json")
        restrict_flag = os.umask(0o077)
        try:
            result_path.write_text(json.dumps(verdict, indent=2))
        finally:
            os.umask(restrict_flag)
        restrict(result_path)
        print(verdict["choices"][0]["message"]["content"])
        print(f"\nFull API response saved to {result_path}")
    else:
        print(
            f"Dispatch (OpenCode harness — no API key required):\n"
            f"  subagent:\n"
            f"    agent: {DEBUG_AGENT}\n"
            f"    model: {HARNESS_MODEL}\n"
            f"    prompt: paste the full text of {request_path}\n"
        )


if __name__ == "__main__":
    main()
