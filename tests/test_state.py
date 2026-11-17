import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from vpnctl.state import StateError, StateStore


class StateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "state"
        self.store = StateStore(self.directory, "test-network")

    def test_explicit_initialization_and_permissions(self):
        with self.assertRaisesRegex(StateError, "Missing state"):
            self.store.read()
        self.assertFalse(self.directory.exists())
        self.store.initialize()
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        for path in self.directory.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(StateError, "already initialized"):
            self.store.initialize()

    def test_missing_registry_cannot_be_silently_recreated(self):
        self.store.initialize()
        self.store.path.unlink()
        with self.assertRaisesRegex(StateError, "Missing state"):
            with self.store.lock():
                self.fail("Must not acquire mutation access")
        with self.assertRaisesRegex(StateError, "already initialized"):
            self.store.initialize()

    def test_rejects_insecure_files_symlinks_wrong_project_and_schema(self):
        original = self.store.initialize()
        self.store.path.chmod(0o644)
        with self.assertRaisesRegex(StateError, "owner-only"):
            self.store.read()
        self.store.path.chmod(0o600)
        with self.assertRaisesRegex(StateError, "does not match"):
            StateStore(self.directory, "other").read()
        self.store.path.write_text(json.dumps({**original, "schema_version": 2}))
        with self.assertRaisesRegex(StateError, "Unsupported"):
            self.store.read()
        self.store.path.unlink()
        target = Path(self.temp.name) / "target"
        target.write_text(json.dumps(original))
        target.chmod(0o600)
        self.store.path.symlink_to(target)
        with self.assertRaisesRegex(StateError, "owner-only"):
            self.store.read()

    def test_failed_atomic_replace_preserves_previous_state(self):
        original = self.store.initialize()
        with self.store.lock():
            candidate = self.store.read()
            candidate["service_secrets"]["link"] = "test-secret"
            with patch("vpnctl.state.os.replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    self.store.save(candidate)
        self.assertEqual(self.store.read(), original)
        self.assertFalse(list(self.directory.glob(".pending-*")))

    def test_second_process_cannot_write(self):
        self.store.initialize()
        script = '''
import sys
from pathlib import Path
from vpnctl.state import StateStore, StateError
try:
    with StateStore(Path(sys.argv[1]), "test-network").lock():
        raise SystemExit(2)
except StateError as error:
    print(error)
'''
        with self.store.lock():
            result = subprocess.run([sys.executable, "-c", script, str(self.directory)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Another writer", result.stdout)

    def test_process_death_before_commit_keeps_whole_previous_state(self):
        original = self.store.initialize()
        script = '''
import os, sys
from pathlib import Path
from unittest.mock import patch
from vpnctl.state import StateStore
store = StateStore(Path(sys.argv[1]), "test-network")
with store.lock():
    value = store.read()
    value["service_secrets"]["link"] = "new-secret"
    with patch("vpnctl.state.os.replace", side_effect=lambda *args: os._exit(9)):
        store.save(value)
'''
        result = subprocess.run([sys.executable, "-c", script, str(self.directory)], timeout=10)
        self.assertEqual(result.returncode, 9)
        self.assertEqual(self.store.read(), original)
        with self.store.lock():
            self.store.save(original)

    def test_save_requires_lock(self):
        value = self.store.initialize()
        with self.assertRaisesRegex(StateError, "writer lock"):
            self.store.save(value)


if __name__ == "__main__":
    unittest.main()
