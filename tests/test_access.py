from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

from vpnctl.access import issue, record_activation
from vpnctl.cli import main
from vpnctl.network import parse_network
from vpnctl.planner import plan
from vpnctl.revisions import record_result, revision, stage_desired
from vpnctl.state import StateError, StateStore
from vpnctl.xray import XrayAdapter, ensure_secrets
from test_network import topology
from test_xray import xray_network


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = StateStore(Path(self.temp.name) / 'state', 'test-network')
        self.store.initialize()

    def test_separate_issuances_and_saved_credential_survive_failed_deployment(self):
        network = xray_network()
        first = issue(self.store, network)
        second = issue(self.store, network, ['entry-1'])
        self.assertNotEqual(first, second)
        self.assertEqual(uuid.UUID(first).version, 4)
        self.assertEqual(uuid.UUID(second).version, 4)
        self.assertEqual(set(self.store.read()['access']), {first, second})
        adapter = XrayAdapter()
        with self.store.lock():
            state = ensure_secrets(self.store, network)
            before = adapter.generate(network, network.connections[1], state)
            stage_desired(self.store, network, 'attempt')
            record_result(self.store, 'entry-1', 'attempt', observed_release=None, path_verified=False, error='Connection failed')
        saved = self.store.read()
        self.assertEqual(adapter.generate(network, network.connections[1], saved), before)
        self.assertEqual(saved['access'][first]['status'], 'pending')
        self.assertEqual(set(saved['access'][first]), {'entries', 'created_at', 'status'})

    def test_invalid_scope_and_write_failure_do_not_issue_access(self):
        network = parse_network(topology())
        for entries in ([], ['exit-1'], ['missing']):
            with self.assertRaises(StateError):
                issue(self.store, network, entries)
        with patch.object(self.store, 'save', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                issue(self.store, network)
        self.assertEqual(self.store.read()['access'], {})

    def test_new_entries_receive_only_scoped_access_and_readiness_tracks_all_entries(self):
        network = xray_network()
        global_access = issue(self.store, network)
        restricted = issue(self.store, network, ['entry-1'])
        entry = next(node for node in network.nodes if node.role == 'entry')
        listener = next(connection for connection in network.connections if connection.kind == 'client')
        new_listener = replace(listener, id='new-listener', node='entry-2')
        network = replace(network, nodes=network.nodes + (replace(entry, id='entry-2', addresses=('192.0.2.3',)),),
                          connections=network.connections + (new_listener,))
        with self.store.lock():
            state = ensure_secrets(self.store, network)
            desired = revision(network, state)
            stage_desired(self.store, network, desired)
            record_result(self.store, 'entry-1', desired, observed_release=desired, path_verified=True)
            state = record_activation(self.store, network, desired)
            self.assertEqual(state['access'][global_access]['status'], 'pending')
            self.assertEqual(state['access'][restricted]['status'], 'active')
            adapter = XrayAdapter()
            config = json.loads(adapter.generate(network, new_listener, state).artifacts[0].content)
            self.assertEqual([client['id'] for client in config['inbounds'][0]['settings']['clients']], [global_access])
            exit_config = adapter.generate(network, network.connections[0], state).artifacts[0].content
            self.assertNotIn(global_access.encode(), exit_config)
            self.assertNotIn(restricted.encode(), exit_config)
            record_result(self.store, 'entry-2', desired, observed_release=desired, path_verified=True)
            state = record_activation(self.store, network, desired)
            self.assertEqual(state['access'][global_access]['status'], 'active')
            self.assertEqual(revision(network, state), desired)

    def test_cli_hides_secret_and_plan_preserves_scope_metadata(self):
        config = Path(self.temp.name) / 'network.toml'
        config.write_text('schema_version=1\nproject_id="test-network"\n')
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(['--network', str(config), '--state-dir', str(self.store.directory), 'access', 'issue']), 0)
        state = self.store.read()
        for credential in state['access']:
            self.assertNotIn(credential, output.getvalue())
        data = topology()
        data['connections'] = []
        network = parse_network(data)
        with self.store.lock():
            state = stage_desired(self.store, network, 'release')
            state['nodes']['entry-1']['error'] = 'All calls pending'
            self.store.save(state)
        report = plan(network, self.store.read())
        self.assertEqual(next(node for node in report['nodes'] if node['node'] == 'entry-1')['error'], 'All calls pending')


if __name__ == '__main__':
    unittest.main()
