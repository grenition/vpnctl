from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from vpnctl.ansible import DeploymentError, NodeResult, RunResult
from vpnctl.deployment import apply
from vpnctl.network import Check, SSH
from vpnctl.state import StateStore
from test_xray import xray_network


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = self.root / 'key.pub'
        self.key.write_text('ssh-ed25519 test-key')
        network = xray_network()
        nodes = tuple(replace(node, provider='ssh', ssh=SSH(node.addresses[0], 'admin', known_hosts_file='/pinned/hosts')) for node in network.nodes)
        checks = (Check('entry-1', 'russian', 'http://ru.test/whoami', {'node': 'russian'}),
                  Check('entry-1', 'foreign', 'http://foreign.test/whoami', {'node': 'foreign'}),
                  Check('exit-1', 'foreign', 'http://foreign.test/whoami', {'node': 'foreign'}))
        self.network = replace(network, nodes=nodes, checks=checks)
        self.store = StateStore(self.root / 'state', network.project_id)
        self.store.initialize()
        with self.store.lock():
            state = self.store.read()
            self.credential = str(uuid.uuid4())
            state['access'][self.credential] = {'entries': 'all', 'status': 'pending'}
            self.store.save(state)
        self.calls = []
        self.failure = None

    def runner(self, playbook, inventory, variables, directory):
        node = next(iter(inventory['all']['hosts']))
        self.calls.append((node, playbook.name))
        failed = (node, playbook.name) == self.failure
        result = NodeResult(status='failed' if failed else 'success', failures=int(failed))
        if playbook.name == 'apply.yml' and not failed:
            result.activation = {'success': True, 'changed': True, 'release_id': variables['vpnctl_release_id']}
        return RunResult('failed' if failed else 'successful', int(failed), {node: result})

    def deploy(self):
        with patch('vpnctl.xray.validate_config'):
            return apply(self.network, self.store, public_key=self.key, admin_cidrs=['192.0.2.0/24'], runner=self.runner)

    def test_partial_result_keeps_secrets_and_retries_saved_release(self):
        self.failure = ('entry-1', 'apply.yml')
        result = self.deploy()
        self.assertFalse(result['success'])
        state = self.store.read()
        self.assertIsNotNone(state['nodes']['exit-1']['applied_release'])
        self.assertIsNone(state['nodes']['entry-1']['applied_release'])
        secrets = state['service_secrets']
        access = state['access']
        saved = {path.name for path in (self.store.directory / 'releases').iterdir()}
        self.failure = None
        self.assertTrue(self.deploy()['success'])
        self.assertEqual(self.store.read()['service_secrets'], secrets)
        self.assertEqual(set(self.store.read()['access']), set(access))
        self.assertEqual(self.store.read()['access'][self.credential]['status'], 'active')
        self.assertEqual({path.name for path in (self.store.directory / 'releases').iterdir()}, saved)
        self.assertNotIn(self.credential, (self.store.directory / 'apply-result.json').read_text())

    def test_failed_exit_does_not_modify_dependent_entry(self):
        self.failure = ('exit-1', 'prepare.yml')
        report = self.deploy()
        self.assertFalse(report['success'])
        self.assertEqual(self.calls, [('exit-1', 'prepare.yml')])
        self.assertIn('required exit', report['nodes']['entry-1']['error'])

    def test_missing_checks_fail_before_state_or_nodes_change(self):
        original = self.store.path.read_bytes()
        self.network = replace(self.network, checks=())
        with self.assertRaisesRegex(DeploymentError, 'checks'):
            self.deploy()
        self.assertEqual(self.store.path.read_bytes(), original)
        self.assertFalse(self.calls)


if __name__ == '__main__':
    unittest.main()
