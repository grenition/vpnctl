from dataclasses import replace
import os
import unittest

from dns_helpers import DNSProbe
from vpnctl.deployment import apply
from vpnctl.network import Check, DNS, Policy, TestDestination
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class ApplyTests(unittest.TestCase):
    def test_prepare_activate_and_repeat_preserve_node_secrets(self):
        probe = DNSProbe(Policy(), DNS())
        lab = probe.lab
        entry = probe.state['resources']['entry-1']['addresses']['mesh']
        exit_address = probe.state['resources']['exit-1']['addresses']['mesh']
        connections = (replace(probe.entry, id='lab-entry', port=24443), replace(probe.exit, id='lab-exit', port=24443))
        network = replace(probe.network, connections=connections,
                          policy=Policy(test_destinations=(TestDestination(entry, 18080, 'russian'), TestDestination(exit_address, 18080, 'foreign'))),
                          checks=(Check('entry-1', 'russian', f'http://{entry}:18080/whoami', {'node': 'entry-1'}),
                                  Check('entry-1', 'foreign', f'http://{exit_address}:18080/whoami', {'node': 'exit-1'}),
                                  Check('exit-1', 'foreign', f'http://{exit_address}:18080/whoami', {'node': 'exit-1'})))
        report = apply(network, lab.store)
        self.assertTrue(report['success'], report)
        saved = lab.store.read()
        pids = {node.id: lab.remote(node.id, 'sudo', 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value').strip() for node in network.nodes}
        repeated = apply(network, lab.store)
        self.assertTrue(repeated['success'], repeated)
        for node in network.nodes:
            self.assertEqual(lab.remote(node.id, 'sudo', 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value').strip(), pids[node.id])
            self.assertEqual(repeated['nodes'][node.id]['activate']['changed'], 0)
        self.assertEqual(lab.store.read()['service_secrets'], saved['service_secrets'])
        self.assertEqual(lab.store.read()['access'], saved['access'])
        atomic_json(lab.store.directory / 'lab/applied-network.json', network.canonical())
        atomic_json(lab.store.directory / 'lab/apply-check.json', {'first': report, 'repeat': repeated, 'pids_preserved': True, 'secrets_preserved': True})


if __name__ == '__main__':
    unittest.main()
