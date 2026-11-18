from dataclasses import replace
import json
import os
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Policy, TestDestination
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class ClosedExitTests(unittest.TestCase):
    def test_stopped_and_empty_exit_groups_preserve_only_local_routes(self):
        lab = Lab()
        entry = lab.state['resources']['entry-1']['addresses']['mesh']
        exit_address = lab.state['resources']['exit-1']['addresses']['mesh']
        probe = DNSProbe(Policy(test_destinations=(TestDestination(entry, 18080, 'russian'), TestDestination(exit_address, 18080, 'foreign'))), DNS())
        routing = probe.adapter.client_config(probe.network, probe.entry, probe.state, probe.credential)['routing']
        for rule in routing['rules']:
            if rule.get('ip') == [entry] and rule.get('port') == '18080':
                rule['outboundTag'] = probe.entry.id
        try:
            probe.start(client_routing=routing)
            response = probe.request(exit_address)
            self.assertEqual(response['rc'], 0)
            self.assertEqual(json.loads(response['body']), {'node': 'exit-1', 'peer': exit_address})
            lab.remote('exit-1', 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe')
            direct = "import http.client,sys; c=http.client.HTTPConnection(sys.argv[1],18080,timeout=3); c.request('GET','/whoami'); print(c.getresponse().read().decode())"
            self.assertEqual(json.loads(lab.remote('entry-1', 'python3', '-c', direct, exit_address)), {'node': 'exit-1', 'peer': entry})
            self.assertNotEqual(probe.request(exit_address)['rc'], 0, 'Foreign traffic bypassed the stopped tunnel')
            local = probe.request(entry)
            self.assertEqual(local['rc'], 0)
            self.assertEqual(json.loads(local['body'])['node'], 'entry-1')
            exit_config = json.loads(probe.adapter.generate(probe.network, probe.exit, probe.state).artifacts[0].content)
            probe.start_servers({'exit-1': exit_config})
            empty = replace(probe.network, connections=(probe.entry,))
            entry_config = json.loads(probe.adapter.generate(empty, probe.entry, probe.state).artifacts[0].content)
            lab.remote('entry-1', 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe')
            probe.start_servers({'entry-1': entry_config})
            self.assertNotEqual(probe.request(exit_address)['rc'], 0, 'Empty exit group enabled direct foreign traffic')
            self.assertEqual(probe.request(entry)['rc'], 0)
            atomic_json(lab.store.directory / 'lab/closed-exit-check.json', {'direct_test_destination_available': True,
                        'stopped_exit_blocked': True, 'empty_exit_group_blocked': True, 'local_route_preserved': True})
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
