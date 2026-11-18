from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest

from vpnctl.adapters import CompatibilityError
from vpnctl.access import issue
from vpnctl.failover import path_group
from vpnctl.network import ConfigError, Failover, parse_network
from vpnctl.state import StateStore
from vpnctl.xray import XrayAdapter, ensure_secrets, validate_config
from test_network import topology
from test_xray import xray_network


class FailoverTests(unittest.TestCase):
    def test_client_candidates_respect_scope_and_active_membership(self):
        network = xray_network()
        entry = network.nodes[0]
        network = replace(network, nodes=network.nodes + (replace(entry, id='entry-2'), replace(entry, id='entry-3', desired_state='draining')),
                          connections=network.connections + tuple(replace(network.connections[1], id=f'client-{i}', node=f'entry-{i}') for i in (2, 3)),
                          failover=Failover('http://203.0.113.9/whoami'))
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / 'state', network.project_id)
            store.initialize()
            credential = issue(store, network)
            restricted = issue(store, network, ['entry-1'])
            with store.lock():
                state = ensure_secrets(store, network)
            adapter = XrayAdapter()
            config = adapter.client_config(network, None, state, credential)
            candidates = [item for item in config['outbounds'] if item['protocol'] == 'vless']
            self.assertEqual({item['tag'] for item in candidates}, {'candidate:client-entry:', 'candidate:client-2:'})
            self.assertTrue(all(item['settings']['vnext'][0]['users'][0]['id'] == credential for item in candidates))
            limited = adapter.client_config(network, None, state, restricted)
            self.assertNotIn('burstObservatory', limited)
            self.assertEqual([item['tag'] for item in limited['outbounds'] if item['protocol'] == 'vless'], ['client-entry'])
            with self.assertRaises(CompatibilityError):
                adapter.client_config(network, network.connections[2], state, restricted)
            if os.environ.get('VPNCTL_XRAY'):
                path = store.directory / 'client.json'
                path.write_text(json.dumps(config))
                validate_config(Path(os.environ['VPNCTL_XRAY']), path)

    def test_groups_never_default_to_direct_or_include_unrelated_outbounds(self):
        settings = Failover('http://203.0.113.9/whoami')
        group = path_group(({'tag': 'first', 'protocol': 'vless'}, {'tag': 'first-second', 'protocol': 'vless'}), settings)
        self.assertEqual([item['tag'] for item in group.outbounds], ['candidate:first:', 'candidate:first-second:', 'foreign-group'])
        self.assertEqual(group.balancers[0]['fallbackTag'], 'block')
        self.assertEqual(group.balancers[0]['strategy']['type'], 'leastPing')
        self.assertEqual(group.observer['pingConfig']['connectivity'], '')
        self.assertIsNone(path_group((), None).target)
        with self.assertRaises(CompatibilityError):
            path_group(({'tag': 'one'}, {'tag': 'two'}), None)

    def test_probe_requires_bootstrap_ip_and_bounded_detection_time(self):
        for value in ({'probe_url': 'http://probe.test/health'},
                      {'probe_url': 'http://203.0.113.1/', 'interval_seconds': 1},
                      {'probe_url': 'http://203.0.113.1/', 'recovery_seconds': 10}):
            data = topology() | {'failover': value}
            with self.assertRaises(ConfigError):
                parse_network(data)

    @unittest.skipUnless(os.environ.get('VPNCTL_XRAY'), 'Requires pinned Xray')
    def test_multiple_exits_pass_engine_validation(self):
        network = xray_network()
        exit_node = next(node for node in network.nodes if node.role == 'exit')
        second = replace(network.connections[0], id='cascade-two', node='exit-2')
        network = replace(network, nodes=network.nodes + (replace(exit_node, id='exit-2', addresses=('192.0.2.3',)),),
                          connections=network.connections + (second,), failover=Failover('http://203.0.113.9/whoami'))
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / 'state', network.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, network)
            output = XrayAdapter().generate(network, network.connections[1], state)
            config = json.loads(output.artifacts[0].content)
            self.assertIn('burstObservatory', config)
            path = store.directory / 'config.json'
            path.write_bytes(output.artifacts[0].content)
            validate_config(Path(os.environ['VPNCTL_XRAY']), path)


if __name__ == '__main__':
    unittest.main()
