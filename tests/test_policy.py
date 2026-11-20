from dataclasses import replace
import unittest

from vpnctl.adapters import CompatibilityError
from vpnctl.network import ConfigError, Policy, parse_network
from vpnctl.policy import compile_policy, domain_groups
from test_network import topology


class PolicyTests(unittest.TestCase):
    def test_foreign_default_resolves_names_then_checks_internal_and_russian_ips(self):
        data = topology()
        data['policy'] = {'default_route': 'foreign', 'russian_domains': ['ru.test'], 'russian_ips': ['192.0.2.0/24']}
        network = parse_network(data)
        for role, target in [('client', 'spb'), ('entry', 'riga'), ('exit', 'direct')]:
            with self.subTest(role=role):
                rules = compile_policy(network, role, foreign_tag=target).routing['rules']
                def route(field, value):
                    return next((i, r['outboundTag']) for i, r in enumerate(rules) if value in r.get(field, ()))
                internal, block = route('ip', '127.0.0.0/8')
                russian, local = route('ip', '192.0.2.0/24')
                known, russian_name = route('domain', 'domain:ru.test')
                any_name, domain_route = route('domain', 'regexp:.+')
                public, ip_route = route('ip', '0.0.0.0/0')
                self.assertLess(internal, russian)
                self.assertLess(russian, public)
                self.assertLess(known, any_name)
                self.assertEqual(block, 'block')
                self.assertEqual(local, 'block' if role == 'exit' else 'direct')
                self.assertEqual(russian_name, 'block' if role == 'exit' else 'resolve-russian')
                self.assertEqual(domain_route, 'block' if role == 'exit' else 'resolve-foreign')
                self.assertEqual(ip_route, target)
                if role != 'exit':
                    resolved, tag = route('inboundTag', 'resolved-foreign')
                    self.assertLess(russian, resolved)
                    self.assertEqual(tag, target)
        missing = compile_policy(network, 'entry', foreign_tag=None)
        self.assertTrue(all(rule['outboundTag'] == 'block' for rule in missing.routing['rules']
                            if rule.get('ip') == ['0.0.0.0/0'] or rule.get('inboundTag') == ['resolved-foreign']))
        self.assertNotIn('default_route', Policy().canonical())
        self.assertEqual(network.canonical()['policy']['default_route'], 'foreign')
        data['policy']['default_route'] = 'direct'
        with self.assertRaisesRegex(ConfigError, 'default_route'):
            parse_network(data)

    def test_domain_conflicts_include_case_suffixes_and_exact_names(self):
        network = parse_network(topology())
        for local, remote in (("Example.test", "example.test."), ("example.test", "full:sub.example.test"), ("full:sub.example.test", "example.test")):
            with self.subTest(local=local, remote=remote), self.assertRaisesRegex(CompatibilityError, "overlap"):
                domain_groups(replace(network, policy=Policy(russian_domains=(local,), foreign_domains=(remote,))))
        self.assertEqual(domain_groups(replace(network, policy=Policy(russian_domains=("full:example.test",), foreign_domains=("full:sub.example.test",)))),
                         (["full:example.test"], ["full:sub.example.test"]))

    def test_priority_default_deny_and_absent_foreign_path(self):
        network = parse_network(topology())
        network = replace(network, policy=Policy(russian_ips=("203.0.113.0/25",), foreign_ips=("203.0.113.0/24",)))
        rules = compile_policy(network, "entry", foreign_tag=None, own_addresses=("198.51.100.1",)).routing['rules']
        self.assertEqual(rules[0]['outboundTag'], 'block')
        self.assertIn('169.254.0.0/16', rules[1]['ip'])
        self.assertIn('198.51.100.1', rules[1]['ip'])
        self.assertEqual(rules[2]['outboundTag'], 'direct')
        self.assertEqual(rules[3]['outboundTag'], 'block')
        self.assertEqual(rules[-1], {'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'block'})
        exit_rules = compile_policy(network, 'exit', foreign_tag=None).routing['rules']
        self.assertEqual(exit_rules[2]['outboundTag'], 'block')
        self.assertEqual(exit_rules[3]['outboundTag'], 'direct')

    def test_domain_resolution_returns_to_ip_policy_before_tunnel(self):
        network = replace(parse_network(topology()), policy=Policy(foreign_domains=('allowed.test',)))
        compiled = compile_policy(network, 'entry', foreign_tag='cascade')
        self.assertEqual(compiled.outbounds[0]['targetStrategy'], 'ForceIPv4')
        self.assertEqual(compiled.outbounds[0]['protocol'], 'loopback')
        rules = compiled.routing['rules']
        resolved = next(rule for rule in rules if rule.get('inboundTag') == ['resolved-foreign'])
        self.assertGreater(rules.index(resolved), 1)
        self.assertEqual(resolved['outboundTag'], 'cascade')
        foreign = compile_policy(network, 'exit', foreign_tag=None)
        self.assertFalse(foreign.outbounds)
        self.assertTrue(all(rule['outboundTag'] == 'block' for rule in foreign.routing['rules']))

    def test_test_exceptions_are_exact_and_restricted_to_lima(self):
        data = topology()
        data['policy']['test_destinations'] = [{'address': '192.168.100.2', 'port': 18080, 'route': 'foreign'}]
        network = parse_network(data)
        rules = compile_policy(network, 'entry', foreign_tag='cascade').routing['rules']
        self.assertEqual(rules[1]['ip'], ['192.168.100.2'])
        self.assertEqual(rules[1]['port'], '18080')
        data['nodes'][0].update(provider='ssh', ssh={'host': '192.0.2.1', 'user': 'admin'})
        with self.assertRaisesRegex(ConfigError, 'Lima'):
            parse_network(data)
        data['nodes'][0]['provider'] = 'lima'
        for address in ('127.0.0.1', '169.254.169.254', 'fe80::1'):
            data['policy']['test_destinations'][0]['address'] = address
            with self.assertRaises(ConfigError):
                parse_network(data)


if __name__ == '__main__':
    unittest.main()
