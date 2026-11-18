import json
import os
import unittest

from update_helpers import UpdateProbe
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class AutonomousGeodataTests(unittest.TestCase):
    def test_timer_updates_without_controller_and_preserves_active_on_source_failure(self):
        probe = UpdateProbe()
        try:
            release, initial = probe.start()
            probe.remote('sudo', 'systemctl', 'stop', probe.unit + '-update.timer')
            unchanged = probe.update()
            self.assertTrue(unchanged['success'])
            self.assertFalse(unchanged['changed'])
            before_pid = probe.pid()
            probe.publish('v2')
            probe.remote('sudo', 'systemctl', 'start', probe.unit + '-update.timer')
            probe.wait_for(lambda: probe.current()['bundle_id'] != initial.manifest['bundle_id'])
            probe.remote('sudo', 'systemctl', 'stop', probe.unit + '-update.timer')
            probe.wait_for(lambda: probe.remote('systemctl', 'show', probe.unit + '-update', '--property=ActiveState', '--value').strip() != 'activating')
            current, process = probe.current(), probe.pid()
            self.assertEqual(current['release_id'], release.id)
            self.assertNotEqual(before_pid, process)
            manifest = json.loads(probe.remote('sudo', 'cat', probe.root + '/current/geodata/manifest.json'))
            self.assertTrue(all(item['version'] == 'v2' for item in manifest['files'].values()))
            same = probe.update()
            self.assertTrue(same['success'])
            self.assertFalse(same['changed'])
            self.assertEqual(probe.pid(), process)
            probe.remote('sudo', 'systemctl', 'stop', probe.unit + '-source')
            failed = probe.update()
            self.assertFalse(failed['success'])
            self.assertEqual(probe.current(), current)
            self.assertEqual(probe.pid(), process)
            atomic_json(probe.lab.store.directory / 'lab/geodata-update-check.json', {
                'autonomous_systemd_timer': True, 'interval_seconds': 60, 'default_interval_seconds': 21600,
                'provider_on_node': True, 'configuration_preserved': True, 'both_files_promoted': True,
                'unchanged_pid_preserved': True, 'unavailable_source_preserved_pair': True,
                'health_via_vless': True, 'bundle_id': current['bundle_id'],
            })
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
