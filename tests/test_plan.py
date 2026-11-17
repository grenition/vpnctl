from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpnctl.cli import main
from vpnctl.diagnostics import redact
from vpnctl.network import parse_network
from vpnctl.planner import plan
from vpnctl.revisions import stage_desired
from vpnctl.state import StateStore
from test_network import topology


class PlanTests(unittest.TestCase):
    def test_plan_is_read_only_and_hides_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / "state", "test-network")
            store.initialize()
            data = topology()
            data["connections"] = []
            network = parse_network(data)
            secret = "b8a38538-832a-4019-978c-3f0b09311e76"
            url = f"https://profiles.example.test/{secret}.json"
            with store.lock():
                state = stage_desired(store, network, "old")
                state["access"][secret] = {"uuid": secret}
                state["service_secrets"]["cascade"] = "opaque-key-material"
                state["nodes"]["entry-1"]["error"] = f"Failed {url} with {secret} and opaque-key-material"
                store.save(state)
            before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in store.directory.iterdir()}
            original = deepcopy(state)
            with patch("socket.socket", side_effect=AssertionError("plan must remain offline")):
                report = plan(network, store.read())
            self.assertEqual(original, store.read())
            self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in store.directory.iterdir()})
            output = json.dumps(report)
            for value in (secret, url, "opaque-key-material"):
                self.assertNotIn(value, output)
            self.assertEqual(report["nodes"][0]["node"], "exit-1")

    def test_cli_plan_json_creates_no_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "network.toml"
            config.write_text('schema_version = 1\nproject_id = "test-network"\n')
            state = root / "state"
            StateStore(state, "test-network").initialize()
            before = set(root.rglob("*"))
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["--network", str(config), "--state-dir", str(state), "plan", "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue())["nodes"], [])
            self.assertEqual(before, set(root.rglob("*")))

    def test_redaction_covers_nested_values_and_secret_keys(self):
        result = redact({"private_key": "hidden", "messages": ["vless://secret@host", "https://host/opaque"]})
        self.assertEqual(result, {"private_key": "[redacted]", "messages": ["[redacted-url]", "[redacted-url]"]})


if __name__ == "__main__":
    unittest.main()
