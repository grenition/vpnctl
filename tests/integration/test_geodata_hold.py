from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest

from update_helpers import UpdateProbe
from vpnctl.bundles import collect_bundle
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class GeodataHoldTests(unittest.TestCase):
    def test_apply_retains_newer_bases_and_explicit_rollback_requires_resume(self):
        probe = UpdateProbe()
        try:
            first_release, first_bundle = probe.start()
            probe.remote('sudo', 'systemctl', 'stop', probe.unit + '-update.timer')
            self.assertTrue(probe.update()['success'])
            probe.publish('v2')
            updated = probe.update()
            self.assertTrue(updated['success'])
            self.assertNotEqual(updated['bundle_id'], first_bundle.manifest['bundle_id'])
            probe.publish('v1')
            network = replace(probe.network, policy=replace(probe.network.policy, foreign_domains=('extra.test',)))
            second_release, stale_bundle = probe.prepare(network)
            with tempfile.TemporaryDirectory(dir=probe.lab.store.directory) as temporary:
                result = probe.activate(second_release, stale_bundle, observed_directory=temporary)
                observed = result.nodes[probe.node].activation
                self.assertTrue(observed['success'])
                self.assertNotEqual(observed['bundle_id'], stale_bundle.manifest['bundle_id'])
                actual = collect_bundle(Path(temporary), probe.lab.store.directory / 'test-observed-geodata', observed['bundle_id'])
                self.assertTrue(all(item['version'] == 'v2' for item in actual.manifest['files'].values()))
                self.assertEqual(actual.manifest['policy_revision'], second_release.manifest['policy_revision'])
            rolled_back = probe.activate(first_release, first_bundle, operation='rollback').nodes[probe.node].activation
            self.assertTrue(rolled_back['geodata_hold'])
            self.assertEqual(probe.current()['bundle_id'], first_bundle.manifest['bundle_id'])
            probe.publish('v2')
            status = probe.update()
            self.assertEqual(status['skipped'], 'held-after-rollback')
            self.assertEqual(status['bundle_id'], first_bundle.manifest['bundle_id'])
            probe.remote('sudo', 'systemctl', 'start', probe.unit + '-update.timer')
            probe.wait_for(lambda: json.loads(probe.remote('sudo', 'cat', probe.root + '/update-status.json'))['checked_at'] != status['checked_at'])
            probe.remote('sudo', 'systemctl', 'stop', probe.unit + '-update.timer')
            scheduled = json.loads(probe.remote('sudo', 'cat', probe.root + '/update-status.json'))
            self.assertEqual(scheduled['skipped'], 'held-after-rollback')
            self.assertEqual(probe.current()['bundle_id'], first_bundle.manifest['bundle_id'])
            reapplied = probe.activate(second_release, stale_bundle).nodes[probe.node].activation
            self.assertTrue(reapplied['geodata_hold'])
            self.assertEqual(probe.update()['skipped'], 'held-after-rollback')
            process = probe.pid()
            resumed = probe.probe.play('geodata-resume.yml', {
                'vpnctl_release_root': probe.root, 'vpnctl_release_data': probe.data, 'vpnctl_release_unit': probe.unit,
                'vpnctl_geodata_expected_release': second_release.id,
            }, nodes=[probe.node]).nodes[probe.node].activation
            self.assertTrue(resumed['success'])
            self.assertFalse(resumed['geodata_hold'])
            self.assertEqual(probe.pid(), process)
            final = probe.update()
            self.assertTrue(final['success'])
            manifest = json.loads(probe.remote('sudo', 'cat', probe.root + '/current/geodata/manifest.json'))
            self.assertTrue(all(item['version'] == 'v2' for item in manifest['files'].values()))
            atomic_json(probe.lab.store.directory / 'lab/geodata-hold-check.json', {
                'apply_kept_newer_files': True, 'retained_files_validated_against_changed_policy': True,
                'actual_bundle_collected_for_rollback': True, 'rollback_restored_saved_bundle': True,
                'timer_respected_hold': True, 'ordinary_apply_preserved_hold': True,
                'explicit_resume_without_restart': True, 'updates_advanced_after_resume': True,
            })
        finally:
            probe.close()


if __name__ == '__main__':
    unittest.main()
