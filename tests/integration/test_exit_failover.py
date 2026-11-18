from dataclasses import replace
import json
import os
import secrets
import time
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Failover, Policy, Resolver, TestDestination
from vpnctl.state import atomic_json
from vpnctl.xray import ensure_secrets


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires two prepared exit VMs')
class ExitFailoverTests(unittest.TestCase):
    def test_one_and_all_exit_failures_keep_traffic_on_permitted_paths(self):
        base = Lab()
        exit_node = next(node for node in base.network.nodes if node.role == 'exit')
        lab = Lab(replace(base.network, nodes=base.network.nodes + (replace(exit_node, id='exit-2'),)))
        entry_address = lab.state['resources']['entry-1']['addresses']['mesh']
        exits = {node: lab.state['resources'][node]['addresses']['mesh'] for node in ('exit-1', 'exit-2')}
        destination = exits['exit-1']
        self.enterContext(lab.permit_tcp('exit-1', (18080, 18443), (entry_address, exits['exit-2'])))
        policy = Policy(russian_domains=('ru.test',), foreign_domains=('foreign.test',),
                        test_destinations=(TestDestination(entry_address, 18080, 'russian'), TestDestination(destination, 18080, 'foreign')))
        dns = DNS(russian=(Resolver('https://target.test:18443/dns-query', (entry_address,), 5000),),
                  foreign=(Resolver('https://target.test:18443/dns-query', (destination,), 10000),))
        probe = DNSProbe(policy, dns, lab=lab)
        second = replace(probe.exit, id='probe-exit-2', node='exit-2')
        probe.network = replace(probe.network, connections=probe.network.connections + (second,),
                                failover=Failover(f'http://{destination}:18080/whoami'))
        with lab.store.lock():
            probe.state = ensure_secrets(lab.store, probe.network)
        name = secrets.token_hex(4) + '.foreign.test'
        def request_until(expected_peer=None):
            started = time.monotonic()
            while time.monotonic() - started < probe.network.failover.recovery_seconds:
                response = probe.request(destination)
                if response['rc'] == 0:
                    peer = json.loads(response['body'])['peer']
                    if expected_peer is None or peer == expected_peer:
                        return peer, time.monotonic() - started
                time.sleep(.25)
            self.fail('Exit failover exceeded the configured recovery deadline')
        def direct_events():
            output = lab.remote('exit-1', 'sudo', 'journalctl', '-u', 'vpnctl-lab', '--no-pager', '-o', 'cat')
            return sum(json.loads(line).get('event') == 'http' and json.loads(line).get('peer') == entry_address
                       for line in output.splitlines() if line.startswith('{"node"'))
        try:
            probe.records({node: {name: [{'type': 'A', 'value': destination, 'ttl': 1}]} for node in lab.ssh})
            probe.start()
            selected, cold = request_until()
            active = next(node for node, address in exits.items() if address == selected)
            backup = next(node for node in exits if node != active)
            lab.remote(active, 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe')
            _, recovered = request_until(exits[backup])
            self.assertLessEqual(recovered, probe.network.failover.recovery_seconds)
            self.assertEqual(probe.query(name).get('rcode'), 0)
            named = probe.request(name)
            self.assertEqual(named['rc'], 0)
            self.assertEqual(json.loads(named['body'])['peer'], exits[backup])
            lab.remote(backup, 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe')
            direct = lab.remote('entry-1', 'curl', '--silent', '--fail', '--max-time', '5', f'http://{destination}:18080/whoami')
            self.assertEqual(json.loads(direct)['peer'], entry_address)
            baseline = direct_events()
            for _ in range(3):
                self.assertNotEqual(probe.request(destination)['rc'], 0)
            self.assertNotEqual(probe.query('uncached.' + name).get('rcode'), 0)
            self.assertFalse(probe.events('uncached.' + name)['entry-1'])
            russian = probe.request(entry_address)
            self.assertEqual(russian['rc'], 0)
            self.assertEqual(json.loads(russian['body'])['node'], 'entry-1')
            self.assertEqual(direct_events(), baseline, 'Foreign application traffic leaked through the entry interface')
            atomic_json(lab.store.directory / 'lab/exit-failover-check.json', {
                'exit_count': 2, 'cold_start_seconds': cold, 'recovery_seconds': recovered,
                'deadline_seconds': probe.network.failover.recovery_seconds, 'foreign_dns_after_failover': True,
                'all_exits_closed': True, 'foreign_direct_leaks': 0, 'russian_route_preserved': True,
            })
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
