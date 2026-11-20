from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from vpnctl.bundles import prepare_bundle
from vpnctl.geodata import GeodataError, parse_sources
from vpnctl.node_runtime import ActivationError, Runtime, digest, read_json
from vpnctl.node_update import Updater
from vpnctl.releases import save_release
from test_activation import FakeService
from test_bundles import fixtures
from test_xray import xray_network


class NodeUpdateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.service = FakeService()
        self.runtime = Runtime(self.root, self.root / 'data', self.service)
        self.files = fixtures()
        self.version = 'v1'
        self.downloads = []
        sources = parse_sources({kind: {'provider': 'manifest', 'location': f'https://source.test/{kind}.json',
                                       'categories': {'russian': ['local'], 'foreign': ['remote'] if kind == 'geosite' else []}}
                                 for kind in self.files}, lab=False)
        self.network = replace(xray_network(), geodata=sources)
        self.updater = Updater(self.runtime, metadata=self.metadata, download=self.download)
        bundle = prepare_bundle(self.network, self.root / 'cache', lambda _: None,
                                metadata=self.metadata, download=self.download)
        self.updater.promote(bundle)
        self.release = save_release(self.root / 'releases', {}, {}, engine_version='26.11.9',
                                    config_revision='a' * 64, policy_revision=digest(self.network.policy.canonical()),
                                    health=[{'url': 'http://fixture.test/whoami', 'expect': {'node': 'exit-1'}}],
                                    geodata_required=True, updates=self.network.canonical())
        self.runtime.activate(self.release.id, bundle.manifest['bundle_id'])
        self.original = self.runtime.current()
        self.downloads.clear()

    def metadata(self, url):
        kind = url.rsplit('/', 1)[-1].split('.')[0]
        return {'version': self.version, 'files': {kind + '.dat': {
            'url': f'https://source.test/{self.version}/{kind}.dat',
            'sha256': hashlib.sha256(self.files[kind]).hexdigest()}}}

    def download(self, url, stream, limit):
        kind = url.rsplit('/', 1)[-1].split('.')[0]
        self.downloads.append(kind)
        stream.write(self.files[kind])

    def test_unchanged_bundle_neither_downloads_nor_restarts(self):
        result = self.updater.run()
        self.assertTrue(result['success'])
        self.assertFalse(result['changed'])
        self.assertEqual(self.downloads, [])
        self.assertEqual(self.service.restarts, 1)
        self.assertEqual(self.runtime.current(), self.original)

    def test_new_bundle_preserves_configuration_and_activates_both_files(self):
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        result = self.updater.run()
        self.assertTrue(result['success'])
        self.assertTrue(result['changed'])
        self.assertEqual(result['release_id'], self.original['release_id'])
        self.assertNotEqual(result['bundle_id'], self.original['bundle_id'])
        self.assertEqual(self.downloads, ['geosite', 'geoip'])
        self.assertEqual(self.service.restarts, 2)
        for kind, contents in self.files.items():
            self.assertEqual((self.root / 'current/geodata' / (kind + '.dat')).read_bytes(), contents)
        self.assertTrue(read_json(self.root / 'update-status.json')['success'])

    def test_republished_identical_files_do_not_restart(self):
        self.version = 'v2'
        result = self.updater.run()
        self.assertTrue(result['success'])
        self.assertFalse(result['changed'])
        self.assertNotEqual(result['available_bundle_id'], result['bundle_id'])
        self.assertEqual(self.downloads, [])
        self.assertEqual(self.service.restarts, 1)

    def test_failed_second_download_preserves_active_pair_and_files(self):
        last_success = self.updater.run()['last_success_at']
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        before = {kind: (self.root / 'current/geodata' / (kind + '.dat')).read_bytes() for kind in self.files}
        def download(url, stream, limit):
            if url.endswith('geoip.dat'):
                raise GeodataError('Unavailable')
            self.download(url, stream, limit)
        self.updater.download = download
        with self.assertRaises(GeodataError):
            self.updater.run()
        self.assertEqual(self.runtime.current(), self.original)
        self.assertEqual(self.service.restarts, 1)
        self.assertFalse(read_json(self.root / 'update-status.json')['success'])
        self.assertEqual(read_json(self.root / 'update-status.json')['last_success_at'], last_success)
        self.assertEqual(list((self.runtime.data / 'downloads').iterdir()), [])
        for kind, contents in before.items():
            self.assertEqual((self.root / 'current/geodata' / (kind + '.dat')).read_bytes(), contents)

    def test_shared_lock_prevents_update_and_unlocked_recovery(self):
        self.updater.metadata = Mock(side_effect=AssertionError('Must not resolve under another operation'))
        with self.runtime.lock(), self.assertRaisesRegex(ActivationError, 'lock'):
            self.updater.run()
        self.updater.metadata.assert_not_called()
        with self.assertRaisesRegex(ActivationError, 'lock'):
            self.runtime.recover()
        self.assertEqual(self.runtime.current(), self.original)

    def test_failed_start_with_new_bases_restores_previous_pair(self):
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        restart = self.service.restart
        def reject_new():
            restart()
            if self.runtime.current() != self.original:
                raise ActivationError('Startup rejected')
        with patch.object(self.service, 'restart', side_effect=reject_new):
            result = self.updater.run()
        self.assertFalse(result['success'])
        self.assertTrue(result['rollback_succeeded'])
        self.assertEqual(self.runtime.current(), self.original)
        self.assertEqual(self.service.restarts, 3)
        self.assertFalse((self.root / 'transaction.json').exists())

    def test_update_interruption_recovers_before_contacting_source(self):
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        self.service.crash = True
        with self.assertRaises(KeyboardInterrupt):
            self.updater.run()
        self.assertNotEqual(self.runtime.current(), self.original)
        self.service.crash = False
        self.updater.metadata = Mock(side_effect=GeodataError('Unavailable'))
        with self.assertRaises(GeodataError):
            self.updater.run()
        self.assertEqual(self.runtime.current(), self.original)
        self.assertFalse((self.root / 'transaction.json').exists())

    def test_apply_keeps_autonomous_bases_and_rollback_holds_until_resume(self):
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        updated = self.updater.run()
        kept = self.runtime.activate(**self.original)
        self.assertEqual(kept['bundle_id'], updated['bundle_id'])
        self.assertFalse(kept['changed'])
        rollback = self.runtime.activate(**self.original, operation='rollback')
        self.assertTrue(rollback['geodata_hold'])
        self.assertEqual(self.runtime.current(), self.original)
        held = self.updater.run()
        self.assertEqual(held['skipped'], 'held-after-rollback')
        self.assertEqual(self.runtime.current(), self.original)
        reapplied = self.runtime.activate(self.release.id, updated['bundle_id'])
        self.assertEqual(reapplied['bundle_id'], self.original['bundle_id'])
        self.assertTrue(reapplied['geodata_hold'])
        before = self.service.restarts
        self.assertTrue(self.runtime.resume()['changed'])
        self.assertEqual(self.service.restarts, before)
        self.assertFalse(self.runtime.resume()['changed'])
        self.assertEqual(self.updater.run()['bundle_id'], updated['bundle_id'])

    def test_changed_policy_revalidates_newer_bases_without_downgrading(self):
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        self.updater.run()
        policy = replace(self.network.policy, foreign_domains=('extra.test',))
        source = replace(self.network.geodata.geosite, categories={'russian': (), 'foreign': ('remote',)})
        network = replace(self.network, policy=policy, geodata=replace(self.network.geodata, geosite=source))
        self.version = 'v1'
        self.files = fixtures()
        stale = prepare_bundle(network, self.root / 'cache', lambda _: None,
                               metadata=self.metadata, download=self.download)
        self.updater.promote(stale)
        release = save_release(self.root / 'releases', {}, {}, engine_version='26.11.9',
                               config_revision='b' * 64, policy_revision=digest(policy.canonical()),
                               health=self.release.manifest['health'], geodata_required=True, updates=network.canonical())
        result = self.runtime.activate(release.id, stale.manifest['bundle_id'])
        self.assertTrue(result['success'])
        actual = read_json(self.root / 'current/geodata/manifest.json')
        self.assertEqual(actual['policy_revision'], digest(policy.canonical()))
        self.assertTrue(all(item['version'] == 'v2' for item in actual['files'].values()))
        self.assertTrue((self.root / 'current/geodata/geoip.dat').read_bytes().endswith(b'\x18\x00'))

    def test_interrupted_rollback_recovers_previous_hold_state(self):
        self.version = 'v2'
        self.files['geoip'] += b'\x18\x00'
        self.updater.run()
        previous = self.runtime.current()
        self.service.crash = True
        with self.assertRaises(KeyboardInterrupt):
            self.runtime.activate(**self.original, operation='rollback')
        self.assertTrue(self.runtime.control()['hold'])
        self.service.crash = False
        self.runtime.resume(expected_release=previous['release_id'])
        self.assertEqual(self.runtime.current(), previous)
        self.assertFalse(self.runtime.control()['hold'])

    def test_resume_rejects_a_different_release_without_clearing_hold(self):
        self.runtime.activate(**self.original, operation='rollback')
        with self.assertRaisesRegex(ActivationError, 'differs'):
            self.runtime.resume(expected_release='c' * 64)
        self.assertTrue(self.runtime.control()['hold'])


if __name__ == '__main__':
    unittest.main()
