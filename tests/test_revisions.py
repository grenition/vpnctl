from pathlib import Path
import tempfile
import unittest

from vpnctl.network import parse_network
from vpnctl.revisions import record_result, revision, stage_desired
from vpnctl.state import StateError, StateStore
from test_network import topology


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = StateStore(Path(self.temp.name) / "state", "test-network")
        self.store.initialize()
        self.network = parse_network(topology())

    def test_reordering_preserves_revision_ids_and_secrets(self):
        data = topology()
        data["nodes"].reverse()
        reordered = parse_network(data)
        self.assertEqual(revision(self.network), revision(reordered))
        with self.store.lock():
            state = self.store.read()
            state["service_secrets"]["cascade"] = "saved-secret"
            self.store.save(state)
            stage_desired(self.store, self.network, "old")
            state = stage_desired(self.store, reordered, "new")
        self.assertEqual(set(state["nodes"]), {"entry-1", "exit-1"})
        self.assertEqual(state["service_secrets"], {"cascade": "saved-secret"})

    def test_partial_results_survive_restart_and_preserve_confirmed_revision(self):
        with self.store.lock():
            stage_desired(self.store, self.network, "old")
            for node in self.network.nodes:
                record_result(self.store, node.id, "old", observed_release="old", path_verified=True)
            stage_desired(self.store, self.network, "new")
            record_result(self.store, "exit-1", "new", observed_release="new", path_verified=True,
                          geodata={"bundle_id": "bundle-2", "updated_at": "2026-11-18T00:00:00Z", "hold": False})
            record_result(self.store, "entry-1", "new", observed_release=None, path_verified=False, error="unreachable")
        state = StateStore(self.store.directory, "test-network").read()
        self.assertEqual(state["operations"]["new"]["status"], "partial")
        self.assertEqual(state["nodes"]["entry-1"]["desired_release"], "new")
        self.assertEqual(state["nodes"]["entry-1"]["applied_release"], "old")
        self.assertEqual(state["nodes"]["exit-1"]["applied_release"], "new")
        self.assertEqual(state["nodes"]["exit-1"]["active_geodata"], "bundle-2")

    def test_process_version_without_verified_path_does_not_confirm(self):
        with self.store.lock():
            stage_desired(self.store, self.network, "new")
            state = record_result(self.store, "exit-1", "new", observed_release="new", path_verified=False)
        self.assertIsNone(state["nodes"]["exit-1"]["applied_release"])
        self.assertEqual(state["nodes"]["exit-1"]["observed_release"], "new")

    def test_existing_id_cannot_change_role(self):
        with self.store.lock():
            stage_desired(self.store, self.network, "old")
            data = topology()
            data["nodes"][0]["role"] = "exit"
            with self.assertRaisesRegex(StateError, "requires a new ID"):
                stage_desired(self.store, parse_network(data), "new")
        self.assertEqual(self.store.read()["nodes"]["entry-1"]["role"], "entry")


if __name__ == "__main__":
    unittest.main()
