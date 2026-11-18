from dataclasses import replace
import json
import os
import shutil
import unittest

from dns_helpers import DNSProbe
from vpnctl.bundles import prepare_bundle
from vpnctl.geodata import Geodata
from vpnctl.network import DNS, Policy
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION, XrayAdapter, validate_config


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires live lab state and cached release assets')
class PublishedGeodataTests(unittest.TestCase):
    def test_concrete_published_releases_with_pinned_engine(self):
        probe = DNSProbe(Policy(), DNS())
        lab = probe.lab
        cache = lab.store.directory / 'geodata-downloads'
        network = replace(probe.network, geodata=Geodata())
        releases = {kind: json.loads((cache / (kind + '-release.json')).read_text()) for kind in ('geosite', 'geoip')}
        network = replace(network, geodata=replace(network.geodata,
                          **{kind: replace(getattr(network.geodata, kind), release=releases[kind]['tag_name']) for kind in releases}))
        def metadata(url):
            return releases['geosite' if 'runetfreedom' in url else 'geoip']
        def download(url, stream, limit):
            with (cache / url.rsplit('/', 1)[-1]).open('rb') as source:
                shutil.copyfileobj(source, stream)
        checked = []
        def validate(candidate):
            config = lab.store.directory / 'lab/geodata-probe.json'
            adapter = XrayAdapter()
            try:
                for connection in network.connections:
                    config.write_bytes(adapter.generate(network, connection, probe.state).artifacts[0].content)
                    config.chmod(0o600)
                    validate_config(lab.store.directory / 'tools/xray', config, geodata=candidate)
                    checked.append(connection.node)
                entry = next(connection for connection in network.connections if connection.kind == 'client')
                atomic_json(config, adapter.client_config(network, entry, probe.state, probe.credential))
                validate_config(lab.store.directory / 'tools/xray', config, geodata=candidate)
                checked.append('client')
            finally:
                config.unlink(missing_ok=True)
        bundle = prepare_bundle(network, lab.store.directory / 'geodata', validate, metadata=metadata, download=download)
        self.assertIn('client', checked)
        atomic_json(lab.store.directory / 'lab/geodata-check.json', {
            'engine_version': ENGINE_VERSION, 'bundle_id': bundle.manifest['bundle_id'],
            'files': bundle.manifest['files'], 'validated_configs': checked,
        })


if __name__ == '__main__':
    unittest.main()
