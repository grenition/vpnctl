import json
import os
import secrets
import socket
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Policy, Resolver, TestDestination
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class DestinationBoundaryTests(unittest.TestCase):
    def test_pinned_ip_russian_priority_multiple_answers_and_cache_change(self):
        lab = Lab()
        entry = lab.state['resources']['entry-1']['addresses']['mesh']
        exit_address = lab.state['resources']['exit-1']['addresses']['mesh']
        suffix = secrets.token_hex(4) + '.foreign.test'
        ordinary, russian, multiple, rotating = ('ordinary.' + suffix, 'russian.' + suffix, 'multiple.' + suffix, 'rotating.' + suffix)
        policy = Policy(foreign_domains=('foreign.test',),
                        test_destinations=(TestDestination(entry, 18080, 'russian'), TestDestination(exit_address, 18080, 'foreign')))
        dns = DNS(foreign=(Resolver('https://target.test:18443/dns-query', (exit_address,), 10000),))
        probe = DNSProbe(policy, dns)
        records = {ordinary: [{'type': 'A', 'value': exit_address, 'ttl': 30}],
                   russian: [{'type': 'A', 'value': entry, 'ttl': 30}],
                   multiple: [{'type': 'A', 'value': entry, 'ttl': 30}, {'type': 'A', 'value': exit_address, 'ttl': 30},
                              {'type': 'AAAA', 'value': '2001:db8:5650::1', 'ttl': 30}],
                   rotating: [{'type': 'A', 'value': entry, 'ttl': 1}]}
        observed = []

        def request(name):
            result = probe.request(name)
            self.assertEqual(result['rc'], 0, result)
            response = json.loads(result['body'])
            self.assertIn(response, ({'node': 'entry-1', 'peer': entry}, {'node': 'exit-1', 'peer': exit_address}))
            return response['node']

        try:
            probe.records({'entry-1': {}, 'exit-1': records})
            divergent = {'domain:foreign.test': '203.0.113.254'}
            probe.start(server_hosts={'entry-1': divergent, 'exit-1': divergent})
            self.assertEqual(request(ordinary), 'exit-1', 'A node re-resolved the client-verified destination')
            self.assertEqual(request(russian), 'entry-1', 'Russian test destination crossed the foreign tunnel')
            answers = probe.query(multiple)
            self.assertEqual(answers.get('rcode'), 0, answers)
            packet = bytes.fromhex(answers['packet'])
            self.assertIn(socket.inet_aton(entry), packet)
            self.assertIn(socket.inet_aton(exit_address), packet)
            for _ in range(6):
                observed.append(request(multiple))
            aaaa = probe.query(multiple, kind=28)
            self.assertEqual(aaaa.get('rcode'), 0, aaaa)
            self.assertEqual(aaaa.get('answers'), 0, aaaa)
            self.assertEqual(request(rotating), 'entry-1')
            records[rotating] = [{'type': 'A', 'value': exit_address, 'ttl': 1}]
            probe.records({'entry-1': {}, 'exit-1': records})
            self.assertEqual(request(rotating), 'exit-1', 'Expired DNS cache retained the previous route')
            probe.close()
            client_routing = {'domainStrategy': 'AsIs', 'rules': [
                {'type': 'field', 'domain': ['domain:foreign.test'], 'outboundTag': probe.entry.id},
                {'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'block'},
            ]}
            probe.start(server_hosts={'entry-1': {'full:' + russian: entry}, 'exit-1': divergent}, client_routing=client_routing)
            self.assertEqual(request(ordinary), 'exit-1', 'Entry failed to pin the IP before the foreign tunnel')
            self.assertEqual(request(russian), 'entry-1', 'Entry forwarded a Russian destination to the exit')
            atomic_json(lab.store.directory / 'lab/ip-boundary-check.json', {
                'engine': ENGINE_VERSION, 'ordinary_domain': True, 'russian_priority': True,
                'multiple_a_routes': observed, 'aaaa_blocked': True, 'cache_change': True,
                'divergent_node_dns_did_not_change_destination': True,
                'entry_pins_domain_requests': True,
            })
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
