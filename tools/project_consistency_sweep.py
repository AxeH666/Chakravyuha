"""Inventory tracked project files and check JSON and local Markdown targets.

Run from the repository root. Findings are observations, not product acceptance.
Markdown anchors, external URLs, fenced examples, reference links and semantic
claims are not checked. Existing verbatim historical reviews may contain broken
links. Output contains file/link names only, never file contents.
"""
import collections
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit


def main():
    root = Path.cwd()
    files = [Path(value) for value in subprocess.check_output(
        ['git', 'ls-files', '-z']).decode().split('\0') if value]
    counts = collections.Counter(path.suffix.lower() or '[no extension]' for path in files)
    invalid_json, missing_links, private_refs = [], [], []
    markdown_count = local_links = 0
    for path in files:
        if not path.is_file():
            continue
        if path.suffix.lower() == '.json':
            try:
                json.loads(path.read_bytes())
            except (ValueError, UnicodeDecodeError) as error:
                invalid_json.append({'file': str(path), 'error': type(error).__name__})
        if path.suffix.lower() != '.md':
            continue
        markdown_count += 1
        content = path.read_text(encoding='utf-8', errors='replace')
        content = re.sub(r'(?ms)^\s*(```|~~~).*?^\s*\1[^\n]*', '', content)
        for target in re.findall(r'(?<!!)\[[^\]\n]+\]\(([^)\n]+)\)', content):
            target = target.strip().split(' ', 1)[0].strip('<>')
            if not target or target.startswith(('#', 'mailto:')) or urlsplit(target).scheme or target.startswith('//'):
                continue
            name = unquote(target.split('#', 1)[0].split('?', 1)[0])
            if not name:
                continue
            local_links += 1
            resolved = (root / path.parent / name).resolve()
            if '/.local/' in str(resolved) or str(resolved).endswith('/.local'):
                private_refs.append({'file': str(path), 'target': target})
            elif not resolved.exists():
                missing_links.append({'file': str(path), 'target': target})
    result = {'tracked_files': len(files), 'extension_counts': dict(counts),
              'tracked_markdown_scanned': markdown_count,
              'local_markdown_links_checked': local_links, 'invalid_json': invalid_json,
              'missing_local_links': missing_links, 'private_local_links': private_refs,
              'limitations': 'Inline local links outside code fences; no anchors, external URLs, reference links or semantic claims.'}
    print(json.dumps(result, indent=2))
    return 1 if invalid_json else 0


if __name__ == '__main__':
    raise SystemExit(main())
