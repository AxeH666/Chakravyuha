"""Inventory public, locked dependencies exposed read-only to the pilot workers."""
from hashlib import sha256
from pathlib import Path

from chakravyuh.decision_log import _private
from chakravyuh.evidence import digest
from chakravyuh.runtime import ROOT


def inventory(path):
    path=Path(path).absolute()
    expected=ROOT/'.local/agent-framework/packages'
    if path!=expected or path.is_symlink():raise ValueError('fixed pilot package directory required')
    _private(path,directory=True)
    if not (path/'pydantic_ai').is_dir():raise ValueError('optional pinned framework packages required')
    files={};entries=0;total=0
    for item in path.rglob('*'):
        entries+=1
        if entries>20000 or len(item.relative_to(path).parts)>32:raise ValueError('framework package entry budget exceeded')
        if item.is_symlink():raise ValueError('framework package links refused')
        if item.is_dir():continue
        if not item.is_file() or item.stat().st_size>64*1024*1024 or len(files)>=10000:
            raise ValueError('bounded public framework package tree required')
        total+=item.stat().st_size
        if total>256*1024*1024:raise ValueError('framework package byte budget exceeded')
        files[str(item.relative_to(path))]=sha256(item.read_bytes()).hexdigest()
    return dict(files=len(files),tree_sha256=digest(files),lock_sha256=sha256((ROOT/'uv.lock').read_bytes()).hexdigest())


if __name__=='__main__':
    print(inventory(ROOT/'.local/agent-framework/packages'))
