"""Reproduce committed manifests at their recorded source boundaries."""

from contextlib import contextmanager
from pathlib import Path
import subprocess
import tempfile

from chakravyuh import release_manifest
from tests.test_adversarial_v1 import historical_git_environment


@contextmanager
def historical_checkout(repo, revision):
    environment = historical_git_environment()
    with tempfile.TemporaryDirectory(prefix="chakra-historical-") as temporary:
        root = Path(temporary) / "checkout"
        git = ["git", "-C", str(repo), "worktree"]
        subprocess.run([*git, "add", "--detach", str(root), revision],
                       env=environment, check=True, capture_output=True, timeout=120)
        try:
            yield root
        finally:
            subprocess.run([*git, "remove", str(root)], env=environment,
                           check=True, capture_output=True, timeout=120)


def assert_current_evidence_matches(test, envelope, checkout, repo):
    """Keep checking the current published evidence after verifying its archive."""
    for artifact in envelope["value"]["artifacts"]:
        if not artifact.get("included", True):
            continue
        for field in ("path", "public_key_path", "checkpoint_path"):
            if field in artifact:
                path = release_manifest._validate_relative(artifact[field])
                current = release_manifest._resolve_under(repo, path)
                historical = release_manifest._resolve_under(checkout, path)
                test.assertEqual(release_manifest._bounded_file_sha256(current),
                                 release_manifest._bounded_file_sha256(historical), str(path))
