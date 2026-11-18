from dataclasses import replace
import json
import os
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.deployment import apply
from vpnctl.network import Check, Failover, TestDestination, parse_network
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an applied network and a prepared second exit')
class ExitAdmissionTests(unittest.TestCase):
    def test_unhealthy_new_exit_preserves_previous_entry_path(self):
        base = Lab()
        network = parse_network(without_nulls(json.loads((base.store.directory / 'lab/applied-network.json').read_text())))
        exit_node = next(node for node in network.nodes if node.role == 'exit')
        service = next(link for link in network.connections if link.kind == 'service')
        second = replace(service, id='admission-exit-2', node='exit-2')
        address = base.state['resources']['exit-2']['addresses']['mesh']
        foreign = base.state['resources']['exit-1']['addresses']['mesh']
        candidate = replace(network, nodes=network.nodes + (replace(exit_node, id='exit-2'),),
                            connections=network.connections + (second,),
                            policy=replace(network.policy, test_destinations=network.policy.test_destinations + (TestDestination(address, 18080, 'foreign'),)),
                            checks=network.checks + (Check('exit-2', 'foreign', f'http://{address}:18080/whoami', {'node': 'incorrect-fixture-identity'}),),
                            failover=Failover(f'http://{foreign}:18080/whoami'))
        lab = Lab(candidate)
        old_pair = lab.remote('entry-1', 'sudo', 'cat', '/etc/vpnctl/current/pair.json')
        old_pid = lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value')
        original = lab.store.read()
        report = apply(candidate, lab.store)
        self.assertFalse(report['success'])
        self.assertTrue(report['nodes']['exit-1']['success'])
        self.assertFalse(report['nodes']['exit-2']['success'])
        self.assertTrue(report['nodes']['exit-2']['activate']['activation']['rollback_succeeded'])
        self.assertIn('required exit', report['nodes']['entry-1']['error'])
        self.assertNotIn('prepare', report['nodes']['entry-1'])
        self.assertEqual(lab.remote('entry-1', 'sudo', 'cat', '/etc/vpnctl/current/pair.json'), old_pair)
        self.assertEqual(lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value'), old_pid)
        saved = lab.store.read()
        self.assertEqual(saved['nodes']['entry-1']['applied_release'], original['nodes']['entry-1']['applied_release'])
        self.assertEqual(set(saved['access']), set(original['access']))
        self.assertTrue(all(saved['service_secrets'][key] == value for key, value in original['service_secrets'].items()))
        probe = DNSProbe(network.policy, network.dns, lab=lab)
        entry = next(link for link in network.connections if link.kind == 'client')
        client = probe.adapter.client_config(network, entry, saved, probe.credential, socks_port=probe.client_port)
        try:
            probe.start_client(config=client)
            response = probe.request(foreign)
            self.assertEqual(response['rc'], 0)
            self.assertEqual(json.loads(response['body'])['peer'], foreign)
        finally:
            probe.close()
        atomic_json(lab.store.directory / 'lab/exit-admission-check.json', {
            'new_exit_rejected': True, 'dependent_entry_unchanged': True, 'previous_path_verified': True,
            'existing_secrets_preserved': True, 'node_results': report['nodes'],
        })


if __name__ == '__main__':
    unittest.main()
