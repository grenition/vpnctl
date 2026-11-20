from dataclasses import replace
import unittest

from vpnctl.dns import compile_dns
from vpnctl.network import ConfigError, DNS, Policy, Resolver, parse_network
from test_network import topology


class DNSTests(unittest.TestCase):
    def test_foreign_default_resolves_unlisted_names_only_through_foreign_resolvers(self):
        network = replace(parse_network(topology()), policy=Policy(russian_domains=('ru.test',), default_route='foreign'))
        dns = compile_dns(network, 'client', foreign_tag='spb')
        self.assertFalse(dns.config['disableFallback'])
        self.assertTrue(dns.config['disableFallbackIfMatch'])
        fallback = [server for server in dns.config['servers'] if not server['skipFallback']]
        self.assertTrue(fallback)
        for server in fallback:
            rule = next(rule for rule in dns.rules if rule.get('inboundTag') == [server['tag']])
            outbound = next(item for item in dns.outbounds if item['tag'] == rule['outboundTag'])
            self.assertEqual(outbound['streamSettings']['sockopt']['dialerProxy'], 'spb')
        self.assertEqual(dns.handler['rules'][0], {'action': 'hijack', 'qType': '1', 'domain': ['regexp:.+']})
        self.assertEqual(dns.handler['rules'][1], {'action': 'return', 'qType': '28', 'domain': ['regexp:.+'], 'rCode': 0})

    def test_literal_doh_addresses_match_ip_and_preserve_bootstrap(self):
        for host, address in [('192.0.2.53', '192.0.2.53'), ('[2001:db8::53]', '2001:db8::53')]:
            resolver = Resolver(f'https://{host}:8443/dns-query', ('198.51.100.53',), 3000)
            network = replace(parse_network(topology()),
                              policy=Policy(russian_domains=('ru.test',), foreign_domains=('foreign.test',)),
                              dns=DNS(russian=(resolver,), foreign=(resolver,)))
            compiled = compile_dns(network, 'client', foreign_tag='entry')
            for rule in compiled.rules[1:]:
                self.assertEqual(rule['ip'], [address])
                self.assertNotIn('domain', rule)
                self.assertEqual(rule['port'], '8443')
            self.assertTrue(all(item['settings']['redirect'] == '198.51.100.53:8443' for item in compiled.outbounds))
            self.assertTrue(all(item['address'] == resolver.url for item in compiled.config['servers'][1:]))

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
