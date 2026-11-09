import contextlib
import io
import getpass
from pathlib import Path
import tempfile
import unittest
import warnings
from unittest.mock import patch

from chakravyuh import drona_setup, runtime


class DronaSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.patch = patch.object(runtime, "ROOT", self.root)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def test_private_exclusive_storage_and_no_secret_output(self):
        secret = "synthetic-dedicated-credential"
        out = io.StringIO()
        with patch("sys.stdin.isatty", return_value=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            target = drona_setup.store_key(lambda _: secret)
            with self.assertRaises(runtime.RuntimeFailure):
                drona_setup.store_key(lambda _: self.fail("must not prompt on overwrite"))
        self.assertEqual(target.read_text(), secret)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(target.parent.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(secret, out.getvalue())

    def test_sarvam_provider_stores_its_own_key_file(self):
        secret = "sk_synthetic-sarvam-credential"
        with patch("sys.stdin.isatty", return_value=True):
            target = drona_setup.store_key(lambda _: secret, provider="sarvam")
        self.assertEqual(target.name, "sarvam-api-key")
        self.assertEqual(target.read_text(), secret)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_unknown_provider_is_rejected_before_prompt(self):
        with self.assertRaises(runtime.RuntimeFailure):
            drona_setup.store_key(lambda _: self.fail("must not prompt"),
                                  provider="unknown")

    def test_refuses_noninteractive_secret_capture(self):
        with patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(runtime.RuntimeFailure):
                drona_setup.store_key(lambda _: self.fail("must not read stdin"))
        self.assertFalse((self.root / ".local/drona/fireworks-api-key").exists())

    def test_rejects_symlinked_or_shared_storage_before_prompt(self):
        base = self.root / ".local"
        base.mkdir(mode=0o700)
        root = base / "drona"
        root.mkdir(mode=0o755)
        with self.assertRaises(runtime.RuntimeFailure):
            drona_setup.store_key(lambda _: self.fail("unsafe path"))
        root.rmdir()
        root.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(runtime.RuntimeFailure):
            drona_setup.directory()

    def test_refuses_existing_symlink_and_invalid_key(self):
        root = drona_setup.directory()
        target = root / "fireworks-api-key"
        target.symlink_to(self.root / "absent")
        with self.assertRaises(runtime.RuntimeFailure):
            drona_setup.store_key(lambda _: self.fail("must not follow link"))
        target.unlink()
        with patch("sys.stdin.isatty", return_value=True):
            with self.assertRaises(runtime.RuntimeFailure):
                drona_setup.store_key(lambda _: "bad\ncredential")
        self.assertFalse(target.exists())

    def test_echo_warning_prevents_secret_capture_and_creation(self):
        def fallback(_):
            warnings.warn("fixture fallback", getpass.GetPassWarning)
            self.fail("echoed input must never be read")
        with patch("sys.stdin.isatty", return_value=True):
            with self.assertRaises(getpass.GetPassWarning):
                drona_setup.store_key(fallback)
        self.assertFalse((self.root / '.local/drona/fireworks-api-key').exists())

    def test_metadata_check_does_not_read_key_or_claim_authentication(self):
        root = drona_setup.directory()
        target = root / 'fireworks-api-key'
        target.write_text('synthetic-fixture-key-12345')
        target.chmod(0o600)
        output = io.StringIO()
        with patch('sys.argv', ['drona_setup', 'check']), patch.object(Path, 'read_text', side_effect=AssertionError('key read')), contextlib.redirect_stdout(output):
            self.assertEqual(drona_setup.main(), 0)
        self.assertIn('provider validity NOT TESTED', output.getvalue())
        self.assertNotIn('synthetic-fixture-key-12345', output.getvalue())
        target.chmod(0o644)
        with patch('sys.argv', ['drona_setup', 'check']), contextlib.redirect_stderr(output):
            self.assertEqual(drona_setup.main(), 1)

    def test_destructive_recovery_refuses_a_non_fireworks_provider(self):
        output = io.StringIO()
        with patch('sys.argv', ['drona_setup', 'replace-key', '--provider', 'sarvam']), \
                patch('chakravyuh.drona_auth_recovery.replace_key') as replace, \
                contextlib.redirect_stderr(output):
            self.assertEqual(drona_setup.main(), 1)
        replace.assert_not_called()
        self.assertIn('Credential setup unavailable', output.getvalue())
        with patch('sys.argv', ['drona_setup', 'remove-rejected-key', '--provider', 'sarvam']), \
                patch('chakravyuh.drona_auth_recovery.remove_rejected_key') as remove, \
                contextlib.redirect_stderr(output):
            self.assertEqual(drona_setup.main(), 1)
        remove.assert_not_called()

    def test_remove_rejected_key_cli_uses_guarded_recovery_without_prompt(self):
        root = drona_setup.directory()
        output = io.StringIO()
        with patch('sys.argv', ['drona_setup', 'remove-rejected-key']), \
                patch('chakravyuh.drona_auth_recovery.remove_rejected_key') as remove, \
                patch.object(drona_setup, 'read_key', side_effect=AssertionError('must not prompt')), \
                contextlib.redirect_stdout(output):
            self.assertEqual(drona_setup.main(), 0)
        remove.assert_called_once_with(root)
        self.assertIn('No provider call made', output.getvalue())


if __name__ == "__main__":
    unittest.main()
