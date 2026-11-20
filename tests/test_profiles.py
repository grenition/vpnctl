import base64
from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from vpnctl.access import issue, record_activation
from vpnctl.adapters import CompatibilityError
from vpnctl.cli import main
from vpnctl.geodata import Geodata, Source
from vpnctl.profiles import export, happ_headers, select_access
from vpnctl.revisions import record_result, revision, stage_desired
from vpnctl.state import StateError, StateStore
from vpnctl.xray import ensure_secrets
from test_xray import xray_network


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.network = xray_network()
        self.store = StateStore(Path(self.temporary.name) / 'state', self.network.project_id)
        self.store.initialize()
        self.credential = issue(self.store, self.network)
        with self.store.lock():
            state = ensure_secrets(self.store, self.network)
            desired = revision(self.network, state)
            stage_desired(self.store, self.network, desired)
            for node in self.network.nodes:
                record_result(self.store, node.id, desired, observed_release=desired, path_verified=True)
            record_activation(self.store, self.network, desired)

    def test_subscription_url_requires_publication_and_selects_the_requested_link(self):
        from vpnctl.publication import DeploymentError, subscription_url
        state = self.store.read()
        with self.assertRaises(DeploymentError):
            subscription_url(state)
        base = 'https://entry.example/subscriptions'
        state['publication'] = {'base_url': base, 'profiles': {self.credential: 'release'}}
        self.assertEqual(subscription_url(state), f'{base}/{self.credential}.json')
        state['access']['later'] = {'created_at': '9999'}
        with self.assertRaises(StateError):
            subscription_url(state)
        with self.assertRaises(DeploymentError):
            subscription_url(state, 2)
        self.assertEqual(subscription_url(state, 1), f'{base}/{self.credential}.json')

    def full_export(self):
        if os.environ.get('VPNCTL_XRAY'):
            return export(self.network, self.store, engine=Path(os.environ['VPNCTL_XRAY']))
        with patch('vpnctl.xray.validate_config'):
            return export(self.network, self.store)

    def test_full_profile_is_valid_private_and_repeatable_without_secret_regeneration(self):
        before = self.store.read()
        report = self.full_export()
        directory = Path(report['directory'])
        config = json.loads((directory / 'config.json').read_bytes())
        headers = json.loads((directory / 'headers.json').read_bytes())
        self.assertEqual(headers['content-type'], 'application/json')
        routing = json.loads(base64.b64decode(headers['routing'].removeprefix('happ://routing/onadd/')))
        self.assertEqual(routing['RemoteDNSType'], 'DoU')
        self.assertEqual(headers['dns-from-json-enable'], 'false')
        self.assertIn('dns', config)
        self.assertIn('routing', config)
        paths = [item for item in config['outbounds'] if item['protocol'] == 'vless']
        self.assertEqual(config['outbounds'][0]['protocol'], 'vless')
        self.assertEqual(paths[0]['streamSettings']['realitySettings']['fingerprint'], 'safari')
        self.assertEqual(config['remarks'], self.network.project_id)
        self.assertEqual(paths[0]['settings']['vnext'][0]['users'][0]['id'], self.credential)
        for path in directory.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            for value in before['service_secrets'].values():
                self.assertNotIn(value['private_key'].encode(), path.read_bytes())
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.full_export(), report)
        self.assertEqual(self.store.read()['service_secrets'], before['service_secrets'])
        self.assertNotIn(self.credential, json.dumps(report))
        self.assertFalse(report['happ_verified'])

    def test_pending_or_stale_access_cannot_export(self):
        for field, value in (('status', 'pending'), ('activated_entries', []), ('config_revision', 'obsolete')):
            with self.subTest(field=field), self.store.lock():
                state = self.store.read()
                original = dict(state['access'][self.credential])
                state['access'][self.credential][field] = value
                self.store.save(state)
            before = self.store.path.read_bytes()
            with self.assertRaises(StateError):
                self.full_export()
            self.assertEqual(self.store.path.read_bytes(), before)
            with self.store.lock():
                state['access'][self.credential] = original
                self.store.save(state)
        self.assertFalse((self.store.directory / 'profiles').exists())

    def test_validation_failure_never_saves_or_marks_candidate_exported(self):
        before = self.store.path.read_bytes()
        with patch('vpnctl.xray.validate_config', side_effect=CompatibilityError('Rejected')):
            with self.assertRaises(CompatibilityError):
                export(self.network, self.store)
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(list((self.store.directory / 'profiles').iterdir()), [])

    def test_diagnostic_uri_uses_standard_fields_and_requires_single_listener(self):
        with self.assertRaises(StateError):
            export(self.network, self.store, format='vless-uri')
        report = export(self.network, self.store, format='vless-uri', connection_id='client-entry')
        uri = (Path(report['directory']) / 'access.txt').read_text().strip()
        parsed = urlsplit(uri)
        self.assertEqual(parsed.scheme, 'vless')
        self.assertEqual(parsed.username, self.credential)
        self.assertEqual(parsed.hostname, '192.0.2.1')
        query = parse_qs(parsed.query)
        self.assertEqual(query['security'], ['reality'])
        self.assertEqual(query['flow'], ['xtls-rprx-vision'])
        self.assertFalse(report['full_policy'])
        self.assertFalse((Path(report['directory']) / 'headers.json').exists())

    def test_metadata_replaces_sources_without_embedding_categories_or_rules(self):
        network = replace(self.network, geodata=Geodata())
        bundle = {'files': {'geosite': {'url': 'https://example.test/site.dat'}, 'geoip': {'url': 'https://example.test/ip.dat'}}}
        def routing(value):
            return json.loads(base64.b64decode(value['routing'].removeprefix('happ://routing/onadd/')))
        first = routing(happ_headers(network, bundle, 100))
        self.assertIn('runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat', first['Geositeurl'])
        network = replace(network, geodata=replace(network.geodata, geosite=Source('manifest', 'https://example.test/manifest.json', 'site.dat', {'russian': (), 'foreign': ()})))
        second = routing(happ_headers(network, bundle, 101))
        self.assertEqual(second['Geositeurl'], 'https://example.test/site.dat')
        self.assertEqual(second['Geoipurl'], first['Geoipurl'])
        self.assertEqual(second['LastUpdated'], '101')
        self.assertFalse(second['DirectSites'])
        self.assertFalse(second['ProxySites'])

    def test_cli_lists_and_exports_without_printing_bearer_credentials(self):
        output = io.StringIO()
        with patch('vpnctl.cli.load_network', return_value=self.network), redirect_stdout(output):
            self.assertEqual(main(['--state-dir', str(self.store.directory), 'access', 'list']), 0)
            self.assertEqual(main(['--state-dir', str(self.store.directory), 'access', 'export', '--format', 'vless-uri', '--connection', 'client-entry']), 0)
        self.assertNotIn(self.credential, output.getvalue())
        issue(self.store, self.network)
        with self.assertRaises(StateError):
            select_access(self.store.read())
        self.assertEqual(select_access(self.store.read(), 1), self.credential)


if __name__ == '__main__':
    unittest.main()
