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


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires two prepared entry VMs')
class EntryFailoverTests(unittest.TestCase):
    def test_client_switches_entry_without_profile_reimport(self):
        base = Lab()
        entry_node = next(node for node in base.network.nodes if node.role == 'entry')
        lab = Lab(replace(base.network, nodes=base.network.nodes + (replace(entry_node, id='entry-2'),)))
        entries = {node: lab.state['resources'][node]['addresses']['mesh'] for node in ('entry-1', 'entry-2')}
        local = entries['entry-1']
        foreign = lab.state['resources']['exit-1']['addresses']['mesh']
        self.enterContext(lab.permit_tcp('entry-1', (18080, 18443), (entries['entry-2'],)))
        destinations = (TestDestination(local, 18080, 'russian'), TestDestination(foreign, 18080, 'foreign'))
        policy = Policy(foreign_domains=('foreign.test',), test_destinations=destinations)
        dns = DNS(russian=(Resolver('https://target.test:18443/dns-query', (local,), 5000),),
                  foreign=(Resolver('https://target.test:18443/dns-query', (foreign,), 10000),))
        probe = DNSProbe(policy, dns, lab=lab)
        second = replace(probe.entry, id='probe-entry-2', node='entry-2')
        probe.network = replace(probe.network, connections=(probe.entry, replace(probe.exit, sources=('entry-1', 'entry-2')), second),
                                failover=Failover(f'http://{foreign}:18080/whoami', timeout_seconds=15, recovery_seconds=60))
        with lab.store.lock():
            probe.state = ensure_secrets(lab.store, probe.network)
        # Russian destinations may use an entry; its source address identifies the selected path.
        client_network = replace(probe.network,
                                 nodes=tuple(replace(node, addresses=(entries[node.id],)) if node.id in entries else node for node in probe.network.nodes),
                                 policy=replace(policy, test_destinations=(replace(destinations[0], route='foreign'), destinations[1])))
        client = probe.adapter.client_config(client_network, None, probe.state, probe.credential, socks_port=probe.client_port)
        name = secrets.token_hex(4) + '.foreign.test'
        def wait_for_path(expected=None):
            started = time.monotonic()
            while time.monotonic() - started < probe.network.failover.recovery_seconds:
                response = probe.request(local)
                if response['rc'] == 0:
                    peer = json.loads(response['body'])['peer']
                    if expected is None or peer == expected:
                        return peer, time.monotonic() - started
                time.sleep(.25)
            self.fail('Client entry failover exceeded its recovery deadline')
        try:
            probe.records({node: {name: [{'type': 'A', 'value': foreign, 'ttl': 1}]} for node in lab.ssh})
            configs = {link.node: json.loads(probe.adapter.generate(probe.network, link, probe.state).artifacts[0].content)
                       for link in probe.network.connections}
            probe.start_servers(configs)
            probe.start_client(config=client)
            pid = lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-lab-client', '--property=MainPID', '--value').strip()
            peer, cold = wait_for_path()
            selected = next(node for node, address in entries.items() if address == peer)
            backup = next(node for node in entries if node != selected)
            lab.remote(selected, 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe')
            _, recovered = wait_for_path(entries[backup])
            self.assertLessEqual(recovered, probe.network.failover.recovery_seconds)
            response = probe.request(name)
            self.assertEqual(response['rc'], 0)
            self.assertEqual(json.loads(response['body'])['peer'], foreign)
            self.assertEqual(lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-lab-client', '--property=MainPID', '--value').strip(), pid)
            atomic_json(lab.store.directory / 'lab/entry-failover-check.json', {
                'entry_count': 2, 'cold_start_seconds': cold, 'recovery_seconds': recovered,
                'deadline_seconds': probe.network.failover.recovery_seconds, 'profile_reimported': False,
                'client_restarted': False, 'foreign_dns_and_cascade': True,
            })
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
