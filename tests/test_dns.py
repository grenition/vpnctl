from dataclasses import replace
import unittest

from vpnctl.dns import compile_dns
from vpnctl.network import ConfigError, DNS, Policy, parse_network
from test_network import topology


class DNSTests(unittest.TestCase):
    def test_groups_are_closed_and_bootstrap_preserves_tls_name(self):
        network = replace(parse_network(topology()), policy=Policy(russian_domains=('ru.test',), foreign_domains=('foreign.test',)))
        compiled = compile_dns(network, 'client', foreign_tag='entry')
        self.assertTrue(compiled.config['disableFallback'])
        self.assertFalse(compiled.config['useSystemHosts'])
        self.assertEqual(compiled.config['servers'][0]['tag'], 'dns-deny')
        self.assertEqual(compiled.rules[0]['outboundTag'], 'block')
        self.assertEqual(compiled.config['servers'][1]['address'], DNS().russian[0].url)
        for item in compiled.config['servers'][1:]:
            self.assertTrue(item['skipFallback'])
            self.assertEqual(item['domains'], ['domain:ru.test'] if item['tag'].startswith('dns-russian') else ['domain:foreign.test'])
        for outbound in compiled.outbounds:
            self.assertIn('redirect', outbound['settings'])
            if outbound['tag'].startswith('doh-foreign'):
                self.assertEqual(outbound['streamSettings']['sockopt']['dialerProxy'], 'entry')
            else:
                self.assertNotIn('streamSettings', outbound)
        empty = compile_dns(network, 'entry', foreign_tag=None)
        self.assertFalse(any(item['tag'].startswith('doh-foreign') for item in empty.outbounds))
        self.assertTrue(all(rule['outboundTag'] == 'block' for rule in empty.rules if rule['inboundTag'][0].startswith('dns-foreign')))

    def test_rejects_unpinned_insecure_or_malformed_resolvers(self):
        for resolver in ({'url': 'http://dns.test/dns-query', 'bootstrap': ['1.1.1.1']},
                         {'url': 'https://dns.test/dns-query', 'bootstrap': []},
                         {'url': 'https://user:pass@dns.test/dns-query', 'bootstrap': ['1.1.1.1']},
                         {'url': 'https://dns.test/dns-query', 'bootstrap': ['dns.test']},
                         {'url': 'https://dns.test/dns-query', 'bootstrap': ['169.254.169.254']},
                         {'url': 'https://dns.test/dns-query', 'bootstrap': ['::1']},
                         {'url': 'https://dns.test/dns-query', 'bootstrap': ['1.1.1.1'], 'timeout_ms': True}):
            data = topology()
            data['dns'] = {'russian': [resolver]}
            with self.subTest(resolver=resolver), self.assertRaises(ConfigError):
                parse_network(data)


if __name__ == '__main__':
    unittest.main()
