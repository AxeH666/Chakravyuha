#!/usr/bin/env python3
"""Assemble and dispatch an independent PR review using DeepSeek V4.1 Flash 1017.

Owner direction (25 October 2026): OpenRouter is retired as the review path.
Independent PR reviews use DeepSeek V4.1 Flash 1017 (Fireworks), dispatched as
an OpenCode reviewer subagent so no API key ever enters source or the prompt.

The script:
  1. verifies the requested base/head revisions exist and head is committed,
  2. assembles a repository-specific reviewer prompt (diff scope, prior-review
     context, EA-01 bounded-limitation rules, verdict format),
  3. writes the request to the ignored restrictive `.local/` storage
     (umask 077, never committed),
  4. prints the exact dispatch call for the reviewer subagent, or — only with
     `--direct` and a key supplied via the environment — calls the Fireworks
     chat-completions API directly. The key is read from the environment and
     is never written to disk or logs.

This tool records review *requests*. The verdict must still be recorded in
`docs/reviews/` with the exact reviewed commit hash.

Usage:
  .venv/bin/python tools/independent_review.py --pr 14 --base main
  .venv/bin/python tools/independent_review.py --pr 14 --base main \
      --context docs/reviews/pr14-independent-second-review.md,LIMITATIONS.md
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

# Owner-approved reviewer model for independent PR review (25 October 2026).
HARNESS_MODEL = "fireworks-ai/accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot"
API_MODEL = "accounts/fireworks/routers/deepseek-v4p1-flash-1017-spot"
API_URL = "https://api.fireworks.ai/inference/v1/chat/completions"
REVIEWER_AGENT = "chakravyuh-reviewer"

PROMPT_TEMPLATE = """\
You are the independent reviewer for PR{pr} in the CHAKRAVYUH repository at
{repo}. Your verdict must be based on the EXACT pushed head `{head}` on branch
`{branch}` (base `{base}`). Verify `git rev-parse HEAD` matches `{head}` and
review only committed content. Uncommitted working-tree changes are NOT part of
this PR unless explicitly stated below.

Review scope: the full PR diff `git diff {base}..{head}`.

Context you must read first:
{context_block}

Standing rules:
- Distinguish blocking defects from documented bounded limitations explicitly.
  EA-01 (CHAKRAVYUH_Execution_Amendment_v1.1.md) permits continued construction
  with documented bounded limitations; a limitation is not a defect and a defect
  is not excused by a limitation.
- No check may have been removed, renamed, padded, or weakened to manufacture a
  pass. Verify check names and thresholds against prior evidence.
- No secrets may be committed. Scan the diff.
- Do not start containers or paid/network services. Read-only checks (git
  log/diff/show, static review, py_compile, hermetic unit tests) are allowed.
- Never treat UI state or application assertions as security evidence.

Working notes (may be empty):
{notes}

Report format: verdict (PASS / PASS-with-non-blocking-findings / BLOCKED), each
finding with severity (BLOCKING / NON-BLOCKING / OBSERVATION), file:line
references, and the exact reviewed commit hash.
"""

DISPATCH_NOTE = """\
Dispatch (OpenCode harness — no API key required):
  subagent:
    agent: {agent}
    model: {model}
    prompt: paste the full text of {request_path}

Record the verdict in docs/reviews/ with the exact reviewed commit hash {head}.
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
    parser.add_argument("--pr", required=True, help="PR number, for labeling")
    parser.add_argument("--base", default="main", help="base revision (default: main)")
    parser.add_argument("--head", default="HEAD", help="head revision (default: current)")
    parser.add_argument("--branch", default=None, help="branch name (default: current)")
    parser.add_argument("--context", default="",
                        help="comma-separated files the reviewer must read first")
    parser.add_argument("--notes", default="", help="extra working notes for the reviewer")
    parser.add_argument("--direct", action="store_true",
                        help="call the Fireworks API directly (needs FIREWORKS_API_KEY "
                             "in the environment); default is harness subagent dispatch")
    args = parser.parse_args()

    head = git("rev-parse", args.head)
    base = git("rev-parse", args.base)
    branch = args.branch or git("branch", "--show-current")
    repo = git("rev-parse", "--show-toplevel")
    git("merge-base", "--is-ancestor", base, head)  # sanity: head contains base

    context_files = [item for item in args.context.split(",") if item]
    context_block = "\n".join(f"- `{item}`" for item in context_files) or "- (none specified)"
    prompt = PROMPT_TEMPLATE.format(
        pr=args.pr, repo=repo, head=head, branch=branch, base=base,
        context_block=context_block, notes=args.notes or "- (none)",
    )

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    request_dir = pathlib.Path(repo) / ".local" / "review-requests"
    request_dir.mkdir(parents=True, exist_ok=True)
    request_path = request_dir / f"pr{args.pr}-{head[:12]}-{stamp}.md"
    old_umask = os.umask(0o077)
    try:
        request_path.write_text(prompt)
    finally:
        os.umask(old_umask)
    restrict(request_path)

    record = {
        "pr": args.pr, "base": base, "head": head, "branch": branch,
        "model": HARNESS_MODEL, "reviewer_agent": REVIEWER_AGENT,
        "request_path": str(request_path), "transport": "direct-api" if args.direct else "harness-subagent",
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
        review_path = request_path.with_suffix(".verdict.json")
        restrict_flag = os.umask(0o077)
        try:
            review_path.write_text(json.dumps(verdict, indent=2))
        finally:
            os.umask(restrict_flag)
        restrict(review_path)
        content = verdict["choices"][0]["message"]["content"]
        print(content)
        print(f"\nFull API response saved to {review_path}")
    else:
        print(DISPATCH_NOTE.format(agent=REVIEWER_AGENT, model=HARNESS_MODEL,
                                   request_path=request_path, head=head))


if __name__ == "__main__":
    main()
