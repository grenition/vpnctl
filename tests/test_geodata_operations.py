from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

import test_deployment
from vpnctl.ansible import NodeResult, RunResult
from vpnctl.cli import main
from vpnctl.geodata_operations import resume
from vpnctl.state import StateError


class GeodataResumeTests(unittest.TestCase):
    def setUp(self):
        test_deployment.DeploymentTests.setUp(self)
        with self.store.lock():
            state = self.store.read()
            state['nodes'] = {node.id: {'role': node.role, 'node_release': 'a' * 64, 'geodata_hold': True,
                                      'active_geodata': 'b' * 64, 'geodata_updated_at': None}
                              for node in self.network.nodes}
            self.store.save(state)

    def runner(self, playbook, inventory, variables, directory):
        self.assertEqual(playbook.name, 'geodata-resume.yml')
        results = {}
        for node, host in inventory['all']['hosts'].items():
            self.assertEqual(host['vpnctl_geodata_expected_release'], 'a' * 64)
            failed = node == self.failure
            results[node] = NodeResult(status='failed' if failed else 'success', activation=None if failed else {
                'success': True, 'changed': True, 'release_id': 'a' * 64, 'bundle_id': 'c' * 64,
                'geodata_hold': False, 'geodata_updated_at': '2026-11-19T00:00:00+00:00',
            })
        return RunResult('failed' if self.failure else 'successful', int(bool(self.failure)), results)

    def test_resume_preserves_failed_node_hold_and_reports_partial_result(self):
        self.failure = 'entry-1'
        result = resume(self.network, self.store, runner=self.runner)
        self.assertFalse(result['success'])
        state = self.store.read()
        self.assertTrue(state['nodes']['entry-1']['geodata_hold'])
        self.assertFalse(state['nodes']['exit-1']['geodata_hold'])
        self.assertEqual(state['nodes']['exit-1']['active_geodata'], 'c' * 64)

    def test_unknown_node_does_not_change_state(self):
        before = self.store.path.read_bytes()
        with self.assertRaises(StateError):
            resume(self.network, self.store, nodes=['unknown'], runner=self.runner)
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_cli_dispatches_explicit_resume_and_returns_failure(self):
        with patch('vpnctl.cli.load_network', return_value=self.network), patch('vpnctl.geodata_operations.resume') as command, redirect_stdout(StringIO()):
            command.return_value = {'success': False, 'nodes': {}}
            self.assertEqual(main(['--state-dir', str(self.store.directory), 'geodata', 'resume', '--node', 'exit-1', '--json']), 1)
        self.assertEqual(command.call_args.kwargs['nodes'], ['exit-1'])


if __name__ == '__main__':
    unittest.main()
