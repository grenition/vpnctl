from pathlib import Path
import tempfile
import unittest

from vpnctl.node_runtime import ActivationError, Runtime, read_json, verify_probe
from vpnctl.releases import save_release


class FakeService:
    def __init__(self):
        self.restarts = 0
        self.stops = 0
        self.reject_validation = False
        self.reject_path = None
        self.crash = False

    def validate(self, release, manifest, geodata):
        if self.reject_validation:
            raise ActivationError('Invalid configuration')

    def healthy(self, release, manifest, geodata):
        if self.crash:
            raise KeyboardInterrupt
        if release.name == self.reject_path:
            raise ActivationError('Path failed')

    def restart(self):
        self.restarts += 1

    def stop(self):
        self.stops += 1


class ActivationTests(unittest.TestCase):
    def test_trace_probe_requires_one_matching_exit_ip(self):
        probe = {'response_format': 'cloudflare-trace', 'expect': {'ip': '192.0.2.42'}}
        verify_probe(probe, b'fl=abc\nip=192.0.2.42\n')
        for wrong in (b'ip=192.0.2.41', b'ip=192.0.2.41\nip=192.0.2.42', b'<html>'):
            with self.subTest(wrong=wrong), self.assertRaises(ActivationError):
                verify_probe(probe, wrong)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.service = FakeService()
        self.runtime = Runtime(self.root, self.root / 'data', self.service)

    def release(self, value):
        return save_release(self.root / 'releases', {'value': value}, {'check': value}, engine_version='26.11.9',
                            config_revision='a' * 64, policy_revision='b' * 64, geodata_required=False,
                            health=[{'url': 'http://fixture.test/whoami', 'expect': {'node': 'exit-1'}}])

    def test_atomic_pair_and_idempotent_healthy_activation(self):
        release = self.release(1)
        self.assertTrue(self.runtime.activate(release.id)['success'])
        pointer = self.root / 'current'
        before = pointer.lstat().st_mtime_ns
        self.assertEqual((pointer / 'config.json').resolve(), (release.path / 'config.json').resolve())
        self.assertFalse(self.runtime.activate(release.id)['changed'])
        self.assertEqual(pointer.lstat().st_mtime_ns, before)
        self.assertEqual(self.service.restarts, 1)
        self.assertEqual(self.release(1), release)

    def test_rejected_config_and_corrupt_files_preserve_current(self):
        first, second = self.release(1), self.release(2)
        self.runtime.activate(first.id)
        self.service.reject_validation = True
        with self.assertRaises(ActivationError):
            self.runtime.activate(second.id)
        self.service.reject_validation = False
        (second.path / 'config.json').write_text('corrupt')
        with self.assertRaisesRegex(ActivationError, 'checksum'):
            self.runtime.activate(second.id)
        self.assertEqual(self.runtime.current()['release_id'], first.id)
        self.assertEqual(self.service.restarts, 1)

    def test_failed_path_restores_and_rechecks_previous_release(self):
        first, second = self.release(1), self.release(2)
        self.runtime.activate(first.id)
        self.service.reject_path = second.id
        result = self.runtime.activate(second.id)
        self.assertFalse(result['success'])
        self.assertTrue(result['rollback_succeeded'])
        self.assertEqual(self.runtime.current()['release_id'], first.id)
        self.assertFalse((self.root / 'transaction.json').exists())
        self.assertEqual(self.service.restarts, 3)

    def test_interrupted_transaction_recovers_before_next_activation(self):
        first, second = self.release(1), self.release(2)
        self.runtime.activate(first.id)
        self.service.crash = True
        with self.assertRaises(KeyboardInterrupt):
            self.runtime.activate(second.id)
        self.assertEqual(read_json(self.root / 'transaction.json')['previous']['release_id'], first.id)
        self.service.crash = False
        self.runtime.activate(first.id)
        self.assertEqual(self.runtime.current()['release_id'], first.id)
        self.assertFalse((self.root / 'transaction.json').exists())

    def test_failed_first_activation_stops_service_and_removes_pointer(self):
        release = self.release(1)
        self.service.reject_path = release.id
        result = self.runtime.activate(release.id)
        self.assertTrue(result['rollback_succeeded'])
        self.assertIsNone(self.runtime.current())
        self.assertEqual(self.service.stops, 1)

    def test_shared_lock_and_traversal_rejection(self):
        release = self.release(1)
        other = Runtime(self.root, self.root / 'data', self.service)
        with self.runtime.lock(), self.assertRaisesRegex(ActivationError, 'lock'):
            other.activate(release.id)
        for invalid in ('../escape', 'latest', ''):
            with self.assertRaises(ActivationError):
                self.runtime.activate(invalid)


if __name__ == '__main__':
    unittest.main()
