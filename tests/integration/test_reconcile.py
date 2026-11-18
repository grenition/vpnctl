import json
import os
import unittest

from lab_helpers import Lab
from vpnctl.deployment import apply
from vpnctl.network import parse_network
from vpnctl.state import atomic_json


def without_nulls(value):
    if isinstance(value, dict):
        return {key: without_nulls(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [without_nulls(item) for item in value]
    return value


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires a successfully applied lab network')
class ReconciliationTests(unittest.TestCase):
    def test_missing_controller_ack_recovers_from_actual_node_release(self):
        lab = Lab()
        network = parse_network(without_nulls(json.loads((lab.store.directory / 'lab/applied-network.json').read_text())))
        original = lab.store.read()
        actual = {}
        processes = {}
        for node in network.nodes:
            actual[node.id] = json.loads(lab.remote(node.id, 'sudo', 'cat', '/etc/vpnctl/current/pair.json'))['release_id']
            processes[node.id] = lab.remote(node.id, 'sudo', 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value')
        with lab.store.lock():
            state = lab.store.read()
            for node in network.nodes:
                state['nodes'][node.id].update(applied_release=None, observed_release=None, node_release=None, error='Activation acknowledgement lost')
            lab.store.save(state)
        report = apply(network, lab.store)
        self.assertTrue(report['success'], report)
        restored = lab.store.read()
        self.assertEqual(restored['access'], original['access'])
        self.assertEqual(restored['service_secrets'], original['service_secrets'])
        self.assertEqual(restored['resources'], original['resources'])
        for node in network.nodes:
            self.assertEqual(restored['nodes'][node.id]['node_release'], actual[node.id])
            self.assertEqual(restored['nodes'][node.id]['applied_release'], original['nodes'][node.id]['applied_release'])
            self.assertEqual(lab.remote(node.id, 'sudo', 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value'), processes[node.id])
            self.assertFalse(report['nodes'][node.id]['activate']['activation']['changed'])
        atomic_json(lab.store.directory / 'lab/reconcile-check.json', {
            'missing_controller_ack_reconciled': True, 'actual_node_releases': actual,
            'pids_preserved': True, 'secrets_preserved': True, 'resources_preserved': True,
        })


if __name__ == '__main__':
    unittest.main()
