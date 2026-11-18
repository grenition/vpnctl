import json
import os
import secrets
import socket
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Policy, Resolver, TestDestination
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class SplitDNSTests(unittest.TestCase):
    def test_groups_cname_fallback_and_unknown_queries(self):
        lab = Lab()
        entry = lab.state['resources']['entry-1']['addresses']['mesh']
        exit_address = lab.state['resources']['exit-1']['addresses']['mesh']
        prefix = secrets.token_hex(4)
        russian, foreign, alias, unknown = (f'{prefix}.{suffix}' for suffix in ('ru.test', 'foreign.test', 'alias.foreign.test', 'unknown.test'))
        policy = Policy(russian_domains=('ru.test',), foreign_domains=('foreign.test',),
                        test_destinations=(TestDestination(entry, 18080, 'russian'), TestDestination(exit_address, 18080, 'foreign')))
        dns = DNS(russian=(Resolver('https://target.test:18443/dns-query', (entry,), 1000),),
                  foreign=(Resolver('https://target.test:18444/dns-query', (exit_address,), 500),
                           Resolver('https://target.test:18443/dns-query', (exit_address,), 10000)))
        probe = DNSProbe(policy, dns)
        offline_foreign, offline_russian = f'offline.{foreign}', f'offline.{russian}'
        records = {offline_russian: [{'type': 'A', 'value': entry, 'ttl': 1}], russian: [{'type': 'A', 'value': entry, 'ttl': 2}],
                   foreign: [{'type': 'A', 'value': exit_address, 'ttl': 2}],
                   alias: [{'type': 'CNAME', 'value': foreign, 'ttl': 2}]}
        try:
            probe.records({'entry-1': {offline_russian: records[offline_russian], russian: records[russian], foreign: [{'type': 'A', 'value': entry, 'ttl': 2}]}, 'exit-1': records})
            probe.start()
            for name, expected in ((russian, entry), (foreign, exit_address), (alias, exit_address)):
                for transport in ('tcp', 'udp'):
                    response = probe.query(name, transport=transport)
                    self.assertEqual(response.get('rcode'), 0, {'name': name, 'transport': transport, **response})
                    self.assertIn(socket.inet_aton(expected), bytes.fromhex(response['packet']))
            for name, expected in ((russian, 'entry-1'), (foreign, 'exit-1'), (alias, 'exit-1')):
                response = probe.request(name)
                self.assertEqual(response['rc'], 0, response)
                self.assertEqual(json.loads(response['body'])['node'], expected)
            ru_events = probe.events(russian)
            foreign_events = probe.events(foreign)
            self.assertTrue(ru_events['entry-1'])
            self.assertFalse(ru_events['exit-1'])
            self.assertTrue(foreign_events['exit-1'])
            self.assertFalse(foreign_events['entry-1'], 'Domain was re-resolved on the entry')
            self.assertTrue(all(event['peer'] == exit_address for event in foreign_events['exit-1']))
            for transport in ('tcp', 'udp'):
                response = probe.query(unknown, transport=transport)
                self.assertEqual(response.get('rcode'), 5, response)
            self.assertFalse(any(probe.events(unknown).values()))
            before = probe.events(russian)
            self.assertEqual(probe.query(russian, kind=15).get('rcode'), 5)
            self.assertEqual(before, probe.events(russian))
            lab.remote('exit-1', 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe')
            self.assertNotEqual(probe.query(offline_foreign).get('rcode'), 0)
            self.assertFalse(any(probe.events(offline_foreign).values()))
            self.assertEqual(probe.query(offline_russian).get('rcode'), 0)
            atomic_json(lab.store.directory / 'lab/dns-check.json', {'russian_direct': True, 'foreign_via_exit': True,
                        'cname': True, 'same_group_fallback': True, 'unknown_no_upstream': True, 'unsupported_type_rejected': True,
                        'tcp_and_udp': True, 'different_node_answers': True, 'no_cross_group_fallback': True})
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
