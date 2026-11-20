import unittest

from vpnctl.network import parse_network, two_hop
from vpnctl.errors import ConfigError


class TwoHopTests(unittest.TestCase):
    def test_foreign_default_and_management_via_entry(self):
        source = {'entry': {'address': '192.0.2.1'}, 'exit': {'address': '198.51.100.2'}}
        network = parse_network(two_hop(source))
        self.assertEqual(network.policy.default_route, 'foreign')
        self.assertEqual(network.nodes[1].ssh.via, 'entry')
        self.assertEqual(network.publication.base_url, 'https://192-0-2-1.sslip.io:8443/subscriptions')
        self.assertEqual(len(network.checks), 3)
        self.assertEqual(network.publication.websocket_port, 10443)
        from vpnctl.publication import nginx_config
        config = nginx_config(network.publication, 'test', {}).decode()
        self.assertIn('proxy_pass http://127.0.0.1:10443;', config)
        self.assertIn('location = /vpn-stream {', config)

    def test_entry_and_exit_cannot_share_an_address(self):
        with self.assertRaisesRegex(ConfigError, 'different IPv4'):
            two_hop({'entry': {'address': '192.0.2.1'}, 'exit': {'address': '192.0.2.1'}})

    def test_rejects_unknown_fields_and_invalid_input(self):
        for value in ({'entry': {'address': 'bad'}}, {'entry': {'address': '192.0.2.1', 'usr': 'root'}}):
            with self.subTest(value=value), self.assertRaises(ConfigError):
                two_hop(value)
