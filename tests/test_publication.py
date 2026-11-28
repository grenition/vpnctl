import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from vpnctl.bundles import digest
from vpnctl.network import ConfigError, Publication, parse_network
from vpnctl.node_runtime import ActivationError, write_json
from vpnctl.publication import nginx_config, save_publication
from vpnctl.publication_runtime import Publisher, check_response
from test_network import topology


CREDENTIAL = '65bb94ae-96af-44ef-92c2-3d83607ba42c'


class FakeWebService:
    def __init__(self):
        self.reloads = 0
        self.reject = None

    def validate(self, directory):
        pass

    def reload(self):
        self.reloads += 1

    def stop(self):
        pass

    def healthy(self, manifest):
        if manifest['descriptor']['profiles'][CREDENTIAL]['profile_id'] == self.reject:
            raise ActivationError('Injected HTTP metadata mismatch')


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.service = FakeWebService()
        self.publisher = Publisher(self.root, self.service)
        self.hosting = Publication('entry-1', 'http://192.0.2.1:18444/subscriptions')

    def release(self, version):
        body = json.dumps({'version': version}).encode()
        profiles = {CREDENTIAL: {'sha256': hashlib.sha256(body).hexdigest(), 'profile_id': version,
                                'headers': {'content-type': 'application/json', 'routing': 'happ://routing/onadd/' + version}}}
        return save_publication(self.root / 'releases', self.hosting, profiles, {CREDENTIAL: body})

    def test_hosting_validation_rejects_public_http_missing_tls_and_port_collisions(self):
        data = topology()
        data['publication'] = {'node': 'entry-1', 'base_url': 'http://192.0.2.1:18444/subscriptions'}
        self.assertEqual(parse_network(data).publication.node, 'entry-1')
        for url in ('http://192.0.2.1:0', 'https://example.test/subscriptions', 'http://192.0.2.1/../secret', 'http://192.0.2.1/?token=secret'):
            data['publication']['base_url'] = url
            with self.subTest(url=url), self.assertRaises(ConfigError):
                parse_network(data)
        data['publication'] = {'node': data['connections'][0]['node'], 'base_url': 'http://192.0.2.1:' + str(data['connections'][0]['port'])}
        with self.assertRaisesRegex(ConfigError, 'conflicts'):
            parse_network(data)
        data['publication'] = {'node': 'entry-1', 'base_url': 'http://example.test/subscriptions'}
        data['nodes'][0].update(provider='ssh', ssh={'host': '192.0.2.1', 'user': 'admin'})
        with self.assertRaises(ConfigError):
            parse_network(data)

    def test_missing_routing_header_rejects_an_otherwise_correct_body(self):
        _, _, manifest = self.release('first')
        expected = manifest['descriptor']['profiles'][CREDENTIAL]
        body = json.dumps({'version': 'first'}).encode()
        check_response(200, expected['headers'], body, expected)
        with self.assertRaisesRegex(ActivationError, 'metadata'):
            check_response(200, {'content-type': 'application/json'}, body, expected)

    def test_immutable_locations_keep_headers_and_body_together_without_access_logs(self):
        release_id, directory, _ = self.release('first')
        config = (directory / 'nginx.conf').read_text()
        self.assertIn('access_log off;', config)
        self.assertIn('error_log /dev/null', config)
        self.assertIn('autoindex off;', config)
        self.assertIn('location / { return 404; }', config)
        self.assertIn('/releases/' + release_id + '/' + CREDENTIAL + '.json', config)
        self.assertNotIn('/current/' + CREDENTIAL, config)
        self.assertTrue(self.publisher.activate(release_id)['success'])
        self.assertFalse(self.publisher.activate(release_id)['changed'])
        self.assertEqual(self.service.reloads, 1)

    def test_websocket_capacity_upgrade_preserves_existing_subscriptions_and_rollback(self):
        self.hosting = Publication('entry-1', 'http://192.0.2.1:18444/subscriptions', websocket_port=10443)
        current, directory, manifest = self.release('first')
        config = (directory / 'nginx.conf').read_bytes()
        self.assertIn(b'worker_connections 4096;', config)
        self.assertIn(b'worker_rlimit_nofile 8192;', config)

        # Releases created before the proxy configuration was part of the identity.
        descriptor = manifest['descriptor'].copy()
        descriptor.pop('nginx_sha256')
        previous = digest(descriptor)
        old_dir = directory.parent / previous
        old_dir.mkdir(mode=0o700)
        body = directory / (CREDENTIAL + '.json')
        (old_dir / body.name).write_bytes(body.read_bytes())
        old_config = nginx_config(self.hosting, previous, descriptor['profiles']).replace(
            b'worker_connections 4096;', b'worker_connections 128;')
        (old_dir / 'nginx.conf').write_bytes(old_config)
        write_json(old_dir / 'manifest.json', dict(manifest, descriptor=descriptor, files={
            **manifest['files'], 'nginx.conf': hashlib.sha256(old_config).hexdigest()}))

        self.assertTrue(self.publisher.activate(previous)['success'])
        self.assertTrue(self.publisher.activate(current)['changed'])
        self.assertEqual(self.release('first')[0], current)
        self.assertFalse(self.publisher.activate(current)['changed'])
        self.assertTrue(self.publisher.activate(previous)['success'])

    def test_corrupt_candidate_and_failed_health_preserve_the_previous_pair(self):
        first, _, _ = self.release('first')
        second, directory, _ = self.release('second')
        self.publisher.activate(first)
        original = (directory / (CREDENTIAL + '.json')).read_bytes()
        (directory / (CREDENTIAL + '.json')).write_bytes(b'incomplete')
        with self.assertRaises(ActivationError):
            self.publisher.activate(second)
        self.assertEqual(self.publisher.current(), first)
        (directory / (CREDENTIAL + '.json')).write_bytes(original)
        self.service.reject = 'second'
        result = self.publisher.activate(second)
        self.assertFalse(result['success'])
        self.assertTrue(result['rollback_succeeded'])
        self.assertEqual(self.publisher.current(), first)

    def test_interrupted_switch_recovers_and_parallel_publication_is_rejected(self):
        first, _, _ = self.release('first')
        second, _, _ = self.release('second')
        self.publisher.activate(first)
        write_json(self.root / 'transaction.json', {'previous': first, 'candidate': second})
        self.publisher.point(second)
        self.assertFalse(self.publisher.activate(first)['changed'])
        self.assertEqual(self.publisher.current(), first)
        with self.publisher.lock(), self.assertRaisesRegex(ActivationError, 'lock'):
            self.publisher.activate(second)


if __name__ == '__main__':
    unittest.main()
