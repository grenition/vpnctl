import json
import os
import unittest

from lab_helpers import Lab
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires the two successful apply runs')
class AppliedSecurityTests(unittest.TestCase):
    def test_repeat_and_os_security_remain_consistent(self):
        lab = Lab()
        report = json.loads((lab.store.directory / 'lab/apply-check.json').read_text())
        self.assertTrue(report['first']['success'])
        self.assertTrue(report['repeat']['success'])
        self.assertTrue(report['pids_preserved'])
        for node in lab.network.nodes:
            self.assertEqual(lab.state['nodes'][node.id]['applied_release'], report['repeat']['config_revision'])
            for step in ('prepare', 'activate', 'firewall'):
                self.assertEqual(report['repeat']['nodes'][node.id][step]['changed'], 0)
            version = lab.remote(node.id, f'/usr/local/lib/vpnctl/xray/{ENGINE_VERSION}/xray', 'version')
            self.assertTrue(version.startswith('Xray ' + ENGINE_VERSION + ' '))
            ssh = lab.remote(node.id, 'sudo', 'sshd', '-T').splitlines()
            self.assertIn('passwordauthentication no', ssh)
            self.assertIn('permitrootlogin no', ssh)
            jail = lab.remote(node.id, 'sudo', 'fail2ban-client', 'status', 'sshd')
            self.assertIn('Status for the jail: sshd', jail)
            timer = lab.remote(node.id, 'systemctl', 'is-active', 'apt-daily-upgrade.timer').strip()
            self.assertEqual(timer, 'active')
            settings = lab.remote(node.id, 'apt-config', 'dump')
            self.assertIn('Unattended-Upgrade::Automatic-Reboot "false";', settings)
            self.assertIn('Unattended-Upgrade::Package-Blacklist:: "xray";', settings)
            self.assertIn('APT::Periodic::Unattended-Upgrade "1";', settings)
        atomic_json(lab.store.directory / 'lab/security-after-apply-check.json', {
            'engine_version': ENGINE_VERSION, 'nodes': [node.id for node in lab.network.nodes],
            'two_successful_applies': True, 'repeat_changes': 0, 'pids_preserved': True,
            'ssh_hardened': True, 'ssh_jail_active': True, 'security_updates_active': True,
            'automatic_reboot': False, 'engine_excluded_from_os_updates': True,
        })


if __name__ == '__main__':
    unittest.main()
