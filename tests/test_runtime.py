"""Lifecycle safety regression tests. Docker enforcement is tested by runtime verify."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chakravyuh import runtime


class RuntimeSafetyTests(unittest.TestCase):
    def test_log_scan_includes_both_container_output_streams(self):
        import subprocess
        with patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["docker"], 0, "normal event\n", "synthetic-secret-canary\n")):
            captured = runtime.run("docker", "logs", "fixture", include_stderr=True)
            self.assertIn("normal event", captured)
            self.assertIn("synthetic-secret-canary", captured)

    def test_missing_runtime_capability_blocks_preflight(self):
        for info in ({"OSType": "windows", "CgroupVersion": "2"},
                     {"OSType": "linux", "CgroupVersion": "1"},
                     {"OSType": "linux", "CgroupVersion": "2", "SecurityOptions": []}):
            with self.subTest(info=info), patch.object(runtime, "run", side_effect=[
                    '{"Server":{"Version":"test"}}', json.dumps(info)]):
                with self.assertRaises(runtime.RuntimeFailure):
                    runtime.preflight()

    def test_missing_or_readable_secret_prevents_compose_start(self):
        with tempfile.TemporaryDirectory() as directory:
            pki = Path(directory) / "pki"
            pki.mkdir()
            manifest = {"state_dir": directory}
            with patch.object(runtime, "preflight"), patch.object(runtime, "ensure_project_owned"), \
                    patch.object(runtime, "compose") as compose:
                with self.assertRaises(runtime.RuntimeFailure):
                    runtime.start(manifest)
                for name in ("ca.crt", "server.crt", "server.key"):
                    (pki / name).write_text("synthetic placeholder for validation test")
                (pki / "server.key").chmod(0o644)
                with self.assertRaises(runtime.RuntimeFailure):
                    runtime.start(manifest)
                compose.assert_not_called()

    def test_refuses_unowned_container_before_mutation(self):
        manifest = {"project": "chakravyuh-test", "instance": "a" * 32}
        with patch.object(runtime, "run", side_effect=["foreign-id", json.dumps([
            {"Config": {"Labels": {"io.chakravyuh.owner": "someone-else"}}}])]) as commands:
            with self.assertRaises(runtime.RuntimeFailure):
                runtime.stop(manifest)
        self.assertEqual(commands.call_count, 2)
        self.assertFalse(any("down" in call.args for call in commands.call_args_list))

    def test_refuses_foreign_network_before_mutation(self):
        manifest = {"project": "chakravyuh-test", "instance": "a" * 32}
        with patch.object(runtime, "run", side_effect=["", "network-id", '[{"Labels": {}}]']) as commands:
            with self.assertRaises(runtime.RuntimeFailure):
                runtime.stop(manifest)
        self.assertEqual(commands.call_count, 3)
        self.assertFalse(any("down" in call.args for call in commands.call_args_list))

    def test_invalid_project_cannot_escape_state_directory(self):
        for project in ("../../foreign", "foreign", "chakravyuh-x/../y", "chakravyuh-x\n"):
            with self.subTest(project=project), self.assertRaises(runtime.RuntimeFailure):
                runtime.load_manifest(project)

    def test_malformed_manifest_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(runtime, "ROOT", Path(directory)):
            state = Path(directory) / ".local/chakravyuh-test"
            state.mkdir(parents=True)
            valid = {"schema_version": 1, "project": "chakravyuh-test", "instance": "a" * 32,
                     "state_dir": str(state), "uid": os.getuid(), "gid": os.getgid(), "port": 18443}
            for value in ([], dict(valid, instance=""), dict(valid, port=True),
                          dict(valid, port=80), dict(valid, uid=0), dict(valid, state_dir="/tmp/foreign")):
                (state / "manifest.json").write_text(json.dumps(value))
                with self.subTest(value=value), self.assertRaises(runtime.RuntimeFailure):
                    runtime.load_manifest("chakravyuh-test")

    def test_cli_errors_do_not_echo_subprocess_output(self):
        import subprocess
        with patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["docker"], 1, "private-key-content", "private-key-content")):
            with self.assertRaisesRegex(runtime.RuntimeFailure, r"^docker command failed \(exit 1\)$"):
                runtime.run("docker", "inspect", "fixture")


if __name__ == "__main__":
    unittest.main()
