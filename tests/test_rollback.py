from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpnctl.access import issue
from vpnctl.ansible import DeploymentError, NodeResult, RunResult
from vpnctl.deployment import apply
from vpnctl.network import Check, SSH
from vpnctl.rollback import rollback
from vpnctl.state import StateError, StateStore
from test_xray import xray_network


class RollbackTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = self.root / 'key.pub'
        self.key.write_text('ssh-ed25519 test')
        network = xray_network()
        self.network = replace(network,
                               nodes=tuple(replace(node, provider='ssh', ssh=SSH(node.addresses[0], 'admin', known_hosts_file='/pinned/hosts')) for node in network.nodes),
                               checks=(Check('entry-1', 'russian', 'http://ru.test/', {'ok': True}),
                                       Check('entry-1', 'foreign', 'http://foreign.test/', {'ok': True}),
                                       Check('exit-1', 'foreign', 'http://foreign.test/', {'ok': True})))
        self.store = StateStore(self.root / 'state', self.network.project_id)
        self.store.initialize()
        self.first = issue(self.store, self.network)
        self.calls = []
        self.preflight_failure = False
        validation = patch('vpnctl.xray.validate_config')
        validation.start()
        self.addCleanup(validation.stop)

    def runner(self, playbook, inventory, variables, directory):
        self.calls.append((playbook.name, tuple(inventory['all']['hosts']), variables))
        failed = self.preflight_failure and playbook.name == 'rollback-preflight.yml'
        nodes = {node: NodeResult(status='failed' if failed else 'success', failures=int(failed)) for node in inventory['all']['hosts']}
        if playbook.name == 'apply.yml':
            for result in nodes.values():
                result.activation = {'success': True, 'release_id': variables['vpnctl_release_id']}
        return RunResult('failed' if failed else 'successful', int(failed), nodes)

    def apply(self, network=None):
        return apply(network or self.network, self.store, public_key=self.key, admin_cidrs=['192.0.2.0/24'], runner=self.runner)

    def test_rollback_reuses_exact_releases_and_preserves_newer_credentials_as_pending(self):
        first = self.apply()
        old_ids = {node: value['node_release'] for node, value in self.store.read()['nodes'].items()}
        newer = issue(self.store, self.network)
        changed = replace(self.network, connections=tuple(replace(link, port=link.port + 1) for link in self.network.connections))
        self.assertTrue(self.apply(changed)['success'])
        secrets = self.store.read()['service_secrets']
        self.calls.clear()
        result = rollback(changed, self.store, first['config_revision'], runner=self.runner)
        self.assertTrue(result['success'])
        saved = self.store.read()
        self.assertEqual({node: value['node_release'] for node, value in saved['nodes'].items()}, old_ids)
        self.assertEqual(saved['service_secrets'], secrets)
        self.assertEqual(set(saved['access']), {self.first, newer})
        self.assertEqual(saved['access'][newer]['status'], 'pending')
        self.assertEqual(saved['access'][self.first]['status'], 'active')
        self.assertEqual(self.calls[0][0], 'rollback-preflight.yml')
        self.assertNotIn('prepare.yml', [call[0] for call in self.calls])
        self.assertEqual([call[1] for call in self.calls if call[0] == 'apply.yml'], [('exit-1',), ('entry-1',)])

    def test_missing_or_unreachable_dependency_refuses_before_state_or_activation_changes(self):
        first = self.apply()
        original = self.store.path.read_bytes()
        self.calls.clear()
        missing = replace(self.network, nodes=self.network.nodes[:1])
        with self.assertRaisesRegex(DeploymentError, 'every saved node'):
            rollback(missing, self.store, first['config_revision'], runner=self.runner)
        self.assertFalse(self.calls)
        self.assertEqual(self.store.path.read_bytes(), original)
        self.preflight_failure = True
        self.assertFalse(rollback(self.network, self.store, first['config_revision'], runner=self.runner)['success'])
        self.assertEqual([call[0] for call in self.calls], ['rollback-preflight.yml'])
        self.assertEqual(self.store.path.read_bytes(), original)

    def test_unverified_target_and_missing_publication_refuse_before_node_changes(self):
        with self.assertRaises(StateError):
            rollback(self.network, self.store, 'a' * 64, runner=self.runner)
        first = self.apply()
        with self.store.lock():
            state = self.store.read()
            state['publication'] = {'release_id': 'a' * 64}
            self.store.save(state)
        self.calls.clear()
        with self.assertRaisesRegex(DeploymentError, 'matching saved publication'):
            rollback(self.network, self.store, first['config_revision'], runner=self.runner)
        self.assertFalse(self.calls)


if __name__ == '__main__':
    unittest.main()
