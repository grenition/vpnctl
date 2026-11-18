from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
import uuid

from vpnctl.dns import compile_dns
from vpnctl.errors import VpnctlError
from vpnctl.geodata import Geodata, GeodataError, parse_sources, providers
from vpnctl.network import parse_network
from vpnctl.policy import domain_groups, ip_groups
from vpnctl.state import StateStore
from vpnctl.xray import XrayAdapter, ensure_secrets
from test_network import topology
from test_xray import xray_network


class GeodataTests(unittest.TestCase):
    def test_defaults_and_provider_swap_preserve_topology_and_credentials(self):
        original = replace(xray_network(), geodata=Geodata())
        sources = parse_sources({
            'geosite': {'provider': 'manifest', 'location': 'https://mirror.test/releases.json',
                        'categories': {'russian': ['local'], 'foreign': ['remote']}},
            'geoip': {'location': 'other/geoip', 'categories': {'russian': ['local-ip']}},
        }, lab=False)
        changed = replace(original, geodata=sources)
        self.assertEqual(original.nodes, changed.nodes)
        self.assertEqual(original.connections, changed.connections)
        self.assertEqual(domain_groups(original)[0], ['ext:geosite.dat:category-ru', 'ext:geosite.dat:ru-available-only-inside'])
        self.assertEqual(domain_groups(changed), (['ext:geosite.dat:local'], ['ext:geosite.dat:remote']))
        self.assertEqual(ip_groups(changed)[0], ['ext:geoip.dat:local-ip'])
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / 'state', original.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, original)
                credential = str(uuid.uuid4())
                state['access'][credential] = {'entries': 'all'}
                store.save(state)
                saved = store.path.read_bytes()
                self.assertEqual(ensure_secrets(store, changed), state)
                self.assertEqual(store.path.read_bytes(), saved)
            before = deepcopy(state)
            adapter = XrayAdapter()
            for network in (original, changed):
                adapter.generate(network, network.connections[1], state)
                config = adapter.client_config(network, network.connections[1], state, credential)
                self.assertIn('ext:geoip.dat:' + ('ru' if network is original else 'local-ip'),
                              [value for rule in config['routing']['rules'] for value in rule.get('ip', [])])
            self.assertEqual(state, before)
        dns = compile_dns(changed, 'client', foreign_tag='entry')
        self.assertEqual(dns.handler['rules'][0]['domain'], ['ext:geosite.dat:local', 'ext:geosite.dat:remote'])

    def test_sources_are_optional_and_parsing_does_not_fetch_releases(self):
        data = topology()
        self.assertIsNone(parse_network(data).geodata)
        data['geodata'] = {}
        self.assertEqual(parse_network(data).geodata, Geodata())

    def test_github_resolves_exact_release_and_checksum(self):
        source = Geodata().geosite
        url = f'https://github.com/{source.location}/releases/download/v1/geosite.dat'
        release = {'tag_name': 'v1', 'assets': [{'name': 'geosite.dat', 'browser_download_url': url, 'digest': 'sha256:' + 'a' * 64}]}
        fetch = Mock(return_value=release)
        asset = providers.get(source).resolve(source, fetch)
        self.assertEqual((asset.version, asset.url, asset.sha256), ('v1', url, 'a' * 64))
        self.assertTrue(fetch.call_args.args[0].endswith('/releases/latest'))
        providers.get(source).resolve(replace(source, release='v1'), fetch)
        self.assertTrue(fetch.call_args.args[0].endswith('/releases/tags/v1'))
        for invalid in ({'tag_name': 'latest'}, {'tag_name': 'v2'},
                        {'assets': [{'name': 'geosite.dat', 'browser_download_url': url, 'digest': None}]},
                        {'assets': [{'name': 'geosite.dat', 'browser_download_url': url.replace('/v1/', '/latest/'), 'digest': 'sha256:' + 'a' * 64}]}):
            with self.subTest(invalid=invalid), self.assertRaises(GeodataError):
                providers.get(source).resolve(replace(source, release='v1'), lambda _: release | invalid)

    def test_timer_settings_and_bounds(self):
        defaults = parse_sources({}, lab=False)
        self.assertEqual(defaults.update_interval_seconds, 21600)
        self.assertEqual(defaults.update_jitter_seconds, 300)
        custom = parse_sources({'update_interval_seconds': 60, 'update_jitter_seconds': 0}, lab=False)
        self.assertEqual((custom.update_interval_seconds, custom.update_jitter_seconds), (60, 0))
        for key, invalid in (('update_interval_seconds', 59), ('update_interval_seconds', True),
                             ('update_interval_seconds', 604801), ('update_jitter_seconds', -1),
                             ('update_jitter_seconds', 604801), ('update_jitter_seconds', False)):
            with self.subTest(key=key, value=invalid), self.assertRaises(VpnctlError):
                parse_sources({key: invalid}, lab=False)

    def test_manifest_provider_and_invalid_configuration(self):
        source = parse_sources({'geosite': {'provider': 'manifest', 'location': 'https://mirror.test/releases.json'}}, lab=False).geosite
        manifest = {'version': '2026-11-18', 'files': {'geosite.dat': {'url': 'https://mirror.test/2026-11-18/sites.dat', 'sha256': 'b' * 64}}}
        asset = providers.get(source).resolve(source, lambda _: manifest)
        self.assertEqual(asset.version, '2026-11-18')
        for version in ('latest', ''):
            with self.assertRaises(VpnctlError):
                providers.get(source).resolve(source, lambda _: manifest | {'version': version})
        for item in ({'provider': 'missing'}, {'format': 'json'}, {'artifact': '../geosite.dat'},
                     {'categories': {'russian': ['ru'], 'foreign': ['ru']}},
                     {'provider': 'manifest', 'location': 'http://mirror.test/release.json'},
                     {'provider': 'manifest', 'location': 'https://user:secret@mirror.test/release.json'}):
            with self.subTest(item=item), self.assertRaises(VpnctlError):
                parse_sources({'geosite': item}, lab=False)
        lab = parse_sources({'geosite': {'provider': 'manifest', 'location': 'http://192.168.64.2/releases.json'}}, lab=True)
        self.assertEqual(lab.geosite.provider, 'manifest')


if __name__ == '__main__':
    unittest.main()
