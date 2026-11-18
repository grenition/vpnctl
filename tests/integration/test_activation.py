from dataclasses import asdict, replace
import json
import os
import unittest

from dns_helpers import DNSProbe
from vpnctl.ansible import run_playbook
from vpnctl.network import DNS, Policy, TestDestination
from vpnctl.releases import save_release
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class NodeActivationTests(unittest.TestCase):
    def test_saved_release_validation_and_shared_activation(self):
        probe = DNSProbe(Policy(), DNS())
        lab = probe.lab
        address = probe.state['resources']['exit-1']['addresses']['mesh']
        connection = replace(probe.exit, listen='127.0.0.1')
        network = replace(probe.network, connections=(connection,),
                          policy=Policy(test_destinations=(TestDestination(address, 18080, 'foreign'),)))
        server = json.loads(probe.adapter.generate(network, connection, probe.state).artifacts[0].content)
        outbound = probe.adapter.outbound(network, connection, probe.state,
                                          probe.state['service_secrets'][connection.id]['uuid'], client=False)
        outbound['settings']['vnext'][0]['address'] = '127.0.0.1'
        check = {'inbounds': [{'tag': 'health-client', 'listen': '127.0.0.1', 'port': 10829, 'protocol': 'socks'}],
                 'outbounds': [outbound]}
        def release(config, expectation='exit-1'):
            return save_release(lab.store.directory / 'test-releases', config, check, engine_version=ENGINE_VERSION,
                                config_revision='a' * 64, policy_revision='b' * 64, geodata_required=False,
                                health=[{'url': f'http://{address}:18080/whoami', 'expect': {'node': expectation}}])
        def apply(candidate):
            return run_playbook(lab.root / 'ansible/lab-activation.yml',
                                {'all': {'hosts': {'exit-1': lab.inventory['all']['hosts']['exit-1']}}},
                                {'vpnctl_probe_enabled': True, 'vpnctl_release_source': str(candidate.path), 'vpnctl_release_id': candidate.id},
                                lab.store.directory, timeout=180)
        def current():
            return lab.remote('exit-1', 'sudo', 'readlink', '/etc/vpnctl-activation-test/current').strip()
        def pid():
            return lab.remote('exit-1', 'sudo', 'systemctl', 'show', 'vpnctl-activation-test', '--property=MainPID', '--value').strip()
        try:
            good = release(server)
            first = apply(good)
            self.assertEqual(first.returncode, 0, asdict(first))
            active, process = current(), pid()
            self.assertNotEqual(process, '0')
            second = apply(good)
            self.assertEqual(second.returncode, 0, asdict(second))
            self.assertEqual(second.nodes['exit-1'].changed, 0, asdict(second))
            self.assertEqual(pid(), process)
            invalid = release({'outbounds': [{'protocol': 'not-a-protocol'}]})
            failed = apply(invalid)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(current(), active)
            self.assertEqual(pid(), process)
            wrong_path = apply(release(server, expectation='wrong-node'))
            self.assertNotEqual(wrong_path.returncode, 0)
            self.assertEqual(current(), active)
            status = json.loads(lab.remote('exit-1', 'sudo', 'cat', '/etc/vpnctl-activation-test/status.json'))
            self.assertTrue(status['rollback_succeeded'])
            atomic_json(lab.store.directory / 'lab/activation-check.json', {
                'engine_version': ENGINE_VERSION, 'initial_activation': True, 'repeat_changes': 0,
                'repeat_pid_preserved': True, 'invalid_config_preserved_active': True,
                'failed_path_rolled_back': True, 'health_via_vless': True,
            })
        finally:
            lab.remote('exit-1', 'sudo', 'systemctl', 'stop', 'vpnctl-activation-test', check=False)
            lab.remote('exit-1', 'sudo', 'rm', '-f', '/etc/systemd/system/vpnctl-activation-test.service', check=False)
            lab.remote('exit-1', 'sudo', 'systemctl', 'daemon-reload', check=False)


if __name__ == '__main__':
    unittest.main()
