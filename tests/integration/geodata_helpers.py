import json
from unittest.mock import patch

from vpnctl.bundles import prepare_bundle
from vpnctl.deployment import apply


def cached_apply(network, lab):
    if network.geodata is None:
        return apply(network, lab.store)
    cache = lab.store.directory / 'geodata-downloads'
    metadata, assets = {}, {}
    for kind in ('geosite', 'geoip'):
        source = getattr(network.geodata, kind)
        release = json.loads((cache / (kind + '-release.json')).read_text())
        assert source.provider == 'github-release' and source.release == release['tag_name']
        metadata[f'https://api.github.com/repos/{source.location}/releases/tags/{source.release}'] = release
        asset = next(item for item in release['assets'] if item['name'] == source.artifact)
        assets[asset['browser_download_url']] = cache / (kind + '.dat')
    def download(url, stream, limit):
        assert assets[url].stat().st_size <= limit
        with assets[url].open('rb') as source:
            while chunk := source.read(1024 * 1024):
                stream.write(chunk)
    with patch('vpnctl.deployment.prepare_controller_bundle', side_effect=lambda n, d, v: prepare_bundle(n, d, v, metadata=metadata.__getitem__, download=download)):
        return apply(network, lab.store)
