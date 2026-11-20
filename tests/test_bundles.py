from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import Mock

from vpnctl.bundles import SourceUnavailable, prepare_bundle, prepare_controller_bundle
from vpnctl.geodat import MESSAGES, conflicting_domains
from vpnctl.geodata import GeodataError, parse_sources
from vpnctl.network import Policy, TestDestination
from vpnctl.policy import compile_policy
from vpnctl.state import StateStore
from vpnctl.xray import XrayAdapter, ensure_secrets, validate_config
from test_xray import xray_network


def fixtures():
    sites = MESSAGES['geosite']()
    sites.entry.add(code='LOCAL').domain.add(type=2, value='local.test')
    sites.entry.add(code='REMOTE').domain.add(type=2, value='foreign.test')
    ips = MESSAGES['geoip']()
    ips.entry.add(code='LOCAL').cidr.add(ip=bytes([203, 0, 113, 0]), prefix=24)
    return {'geosite': sites.SerializeToString(), 'geoip': ips.SerializeToString()}


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.files = fixtures()
        self.sources = parse_sources({kind: {'provider': 'manifest', 'location': f'https://source.test/{kind}.json',
                                            'categories': {'russian': ['local'], 'foreign': ['remote'] if kind == 'geosite' else []}}
                                      for kind in self.files}, lab=False)
        self.network = replace(xray_network(), geodata=self.sources,
                               policy=Policy(test_destinations=(TestDestination('192.168.100.5', 18080, 'foreign'),)))
        self.events = []

    def test_controller_rechecks_cached_bundle_for_same_policy_during_outage(self):
        unavailable = Mock(side_effect=SourceUnavailable('rate limit'))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = prepare_controller_bundle(self.network, root, lambda path: None,
                                              metadata=self.metadata, download=self.download)
            validate = Mock()
            with self.assertWarns(UserWarning):
                cached = prepare_controller_bundle(self.network, root, validate, metadata=unavailable)
            self.assertEqual(first, cached)
            validate.assert_called_once_with(first.path)
            changed = replace(self.network, policy=replace(self.network.policy, default_route='foreign'))
            with self.assertRaises(SourceUnavailable):
                prepare_controller_bundle(changed, root, validate, metadata=unavailable)
            (first.path / 'geosite.dat').write_bytes(b'corrupt')
            with self.assertRaisesRegex(GeodataError, 'checksum'):
                prepare_controller_bundle(self.network, root, validate, metadata=unavailable)

    def metadata(self, url):
        kind = url.rsplit('/', 1)[-1].split('.')[0]
        self.events.append(('resolve', kind))
        return {'version': kind + '-v1', 'files': {kind + '.dat': {'url': f'https://source.test/v1/{kind}.dat',
                                                                'sha256': hashlib.sha256(self.files[kind]).hexdigest()}}}

    def download(self, url, stream, limit):
        kind = url.rsplit('/', 1)[-1].split('.')[0]
        self.events.append(('download', kind))
        stream.write(self.files[kind])

    def prepare(self, path, network=None, **kwargs):
        return prepare_bundle(network or self.network, path, kwargs.pop('validate', lambda _: None),
                              metadata=self.metadata, download=kwargs.pop('download', self.download), **kwargs)

    def test_bundle_fixes_both_versions_before_download_and_keeps_external_references(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bundles'
            bundle = self.prepare(path)
            self.assertEqual(self.events[:2], [('resolve', 'geosite'), ('resolve', 'geoip')])
            self.assertEqual(bundle.manifest['files']['geosite']['version'], 'geosite-v1')
            self.assertEqual(bundle.manifest['files']['geoip']['version'], 'geoip-v1')
            self.assertEqual({p.name for p in bundle.path.iterdir()}, {'geosite.dat', 'geoip.dat', 'manifest.json'})
            routing = compile_policy(self.network, 'entry', foreign_tag='cascade').routing
            rendered = json.dumps(routing)
            self.assertIn('ext:geosite.dat:local', rendered)
            self.assertNotIn('local.test', rendered)
            self.assertIn('192.168.100.5', rendered)
            before = (bundle.path / 'manifest.json').stat().st_mtime_ns
            self.assertEqual(self.prepare(path).path, bundle.path)
            self.assertEqual((bundle.path / 'manifest.json').stat().st_mtime_ns, before)
            self.assertEqual(sum(event[0] == 'download' for event in self.events), 2)

    def test_bad_candidates_preserve_previous_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'bundles'
            good = self.prepare(root)
            original = {p.name: p.read_bytes() for p in good.path.iterdir()}
            cases = ('checksum', 'format', 'category', 'conflict', 'engine', 'source')
            for case in cases:
                self.files = fixtures()
                self.files['geoip'] += b'\x18\x00'  # Valid unknown field creates a new candidate.
                kwargs = {}
                network = self.network
                if case == 'checksum':
                    kwargs['download'] = lambda url, stream, limit: stream.write(b'corrupt')
                elif case == 'format':
                    self.files['geoip'] = b'not protobuf'
                elif case == 'category':
                    sources = replace(self.sources, geosite=replace(self.sources.geosite, categories={'russian': ('missing',), 'foreign': ()}))
                    network = replace(network, geodata=sources)
                elif case == 'conflict':
                    network = replace(network, policy=replace(network.policy, foreign_domains=('sub.local.test',)))
                elif case == 'engine':
                    kwargs['validate'] = Mock(side_effect=GeodataError('Engine rejected candidate'))
                else:
                    kwargs['download'] = Mock(side_effect=GeodataError('Source unavailable'))
                with self.subTest(case=case), self.assertRaises(GeodataError):
                    self.prepare(root, network, **kwargs)
                self.assertEqual(list(root.iterdir()), [good.path])
                self.assertEqual({p.name: p.read_bytes() for p in good.path.iterdir()}, original)

    def test_http_provider_delivers_an_entire_candidate(self):
        files = self.files
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                kind = self.path.rsplit('/', 1)[-1].split('.')[0]
                if self.path.endswith('.json'):
                    body = json.dumps({'version': 'v1', 'files': {kind + '.dat': {
                        'url': f'http://127.0.0.1:{self.server.server_port}/v1/{kind}.dat',
                        'sha256': hashlib.sha256(files[kind]).hexdigest()}}}).encode()
                else:
                    body = files[kind]
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            sources = replace(self.sources, **{kind: replace(getattr(self.sources, kind), location=f'http://127.0.0.1:{server.server_port}/{kind}.json')
                                               for kind in files})
            with tempfile.TemporaryDirectory() as directory:
                bundle = prepare_bundle(replace(self.network, geodata=sources), Path(directory), lambda _: None)
                for kind, data in files.items():
                    self.assertEqual((bundle.path / (kind + '.dat')).read_bytes(), data)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_overlap_checks_full_names_suffixes_and_patterns(self):
        for left, right, expected in (
            ((2, 'local.test'), (3, 'sub.local.test'), True),
            ((3, 'sub.local.test'), (2, 'local.test'), True),
            ((3, 'local.test'), (3, 'sub.local.test'), False),
            ((2, 'local.test'), (2, 'foreign.test'), False),
            ((0, 'local'), (3, 'local.test'), True),
            ((1, r'^local\.'), (3, 'foreign.test'), False),
            ((1, r'^local\.'), (2, 'foreign.test'), True),
        ):
            with self.subTest(left=left, right=right):
                self.assertEqual(conflicting_domains([left], [right]), expected)
                self.assertEqual(conflicting_domains([right], [left]), expected)

    @unittest.skipUnless(os.environ.get('VPNCTL_XRAY'), 'Requires pinned Xray')
    def test_external_categories_work_in_routing_and_dns_with_pinned_engine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = StateStore(root / 'state', self.network.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, self.network)
            config = root / 'config.json'
            adapter = XrayAdapter()
            def validate(candidate):
                for connection in self.network.connections:
                    config.write_bytes(adapter.generate(self.network, connection, state).artifacts[0].content)
                    validate_config(Path(os.environ['VPNCTL_XRAY']), config, geodata=candidate)
            self.prepare(root / 'bundles', validate=validate)


if __name__ == '__main__':
    unittest.main()
