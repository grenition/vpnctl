from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_network import topology
from vpnctl.ansible import DeploymentError
from vpnctl.network import parse_network
from vpnctl.retirement import begin_transitions, finish_transitions
from vpnctl.state import StateStore


class RetirementTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.network = parse_network(topology())
        self.store = StateStore(Path(temp.name) / 'state', self.network.project_id)
        self.store.initialize()
        self.target = next(node for node in self.network.nodes if node.role == 'exit')
        self.draining = self.request('draining')
        self.absent = self.request('absent')
        with self.store.lock():
            state = self.store.read()
            state['nodes'] = {node.id: {'role': node.role, 'desired_state': 'active', 'applied_release': 'old'}
                              for node in self.network.nodes}
            self.store.save(state)
        self.snapshot = patch('vpnctl.snapshots.load_snapshot', return_value=(self.network, {}))
        self.snapshot.start()
        self.addCleanup(self.snapshot.stop)

    def request(self, stage):
        return replace(self.network, nodes=tuple(replace(node, desired_state=stage) if node == self.target else node
                                                 for node in self.network.nodes))

    def test_grace_survives_retry_and_publication_blocks_removal(self):
        with self.store.lock(), patch('time.time', return_value=100):
            with self.assertRaisesRegex(DeploymentError, 'apply draining'):
                begin_transitions(self.absent, self.store, 0)
            begin_transitions(self.draining, self.store, 60)
            begin_transitions(self.absent, self.store, 0)
            def finish():
                report = {'config_revision': 'new', 'success': True, 'nodes': {'entry-1': {'success': True}}}
                finish_transitions(self.absent, self.store, report, None)
                return report['nodes'][self.target.id]
            self.assertIn('grace', finish()['error'])
            state = self.store.read()
            state['publication'] = {'config_revision': 'old'}
            self.store.save(state)
            with patch('time.time', return_value=170):
                self.assertIn('Publish', finish()['error'])
            self.assertEqual(self.store.read()['nodes'][self.target.id]['desired_state'], 'draining')

    def test_omission_and_retargeting_are_rejected(self):
        with self.store.lock():
            with self.assertRaisesRegex(DeploymentError, 'omitting'):
                begin_transitions(self.draining.serving(), self.store, 0)
            begin_transitions(self.draining, self.store, 0)
            changed = replace(self.absent, nodes=tuple(replace(node, addresses=('203.0.113.1',)) if node.id == self.target.id
                                                       else node for node in self.absent.nodes))
            with self.assertRaisesRegex(DeploymentError, 'identity'):
                begin_transitions(changed, self.store, 0)
