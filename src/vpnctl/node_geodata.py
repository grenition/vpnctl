from copy import deepcopy
import shutil
import tempfile
from pathlib import Path

from vpnctl.bundles import Bundle
from vpnctl.errors import VpnctlError
from vpnctl.geodat import catalog, validate_policy
from vpnctl.node_runtime import ActivationError, digest, read_json, write_json
from vpnctl.node_update import Updater
from vpnctl.snapshots import saved_network


def retained_bundle(runtime, release, previous, requested, held):
    old_release, old_manifest, active = runtime.release(**previous)
    target = read_json(release / 'update.json')
    old = read_json(old_release / 'update.json') if old_manifest.get('geodata_updates') else {}
    same_sources = all(
        {key: value for key, value in old.get('geodata', {}).get(kind, {}).items() if key != 'categories'}
        == {key: value for key, value in target['geodata'][kind].items() if key != 'categories'}
        for kind in ('geosite', 'geoip'))
    if not held and not same_sources:
        return requested
    try:
        network = saved_network(target)
        catalogs = {kind: catalog(kind, (active / (kind + '.dat')).read_bytes()) for kind in ('geosite', 'geoip')}
        validate_policy(catalogs, network)
        manifest = deepcopy(read_json(active / 'manifest.json'))
        manifest['policy_revision'] = read_json(release / 'manifest.json')['policy_revision']
        for kind in ('geosite', 'geoip'):
            source = getattr(network.geodata, kind)
            manifest['files'][kind]['categories'] = {key: list(value) for key, value in source.categories.items()}
        manifest.pop('bundle_id')
        manifest['bundle_id'] = digest(manifest)
        if manifest['bundle_id'] == previous['bundle_id']:
            return previous['bundle_id']
        with tempfile.TemporaryDirectory(prefix='.retained-', dir=runtime.data) as temporary:
            candidate = Path(temporary)
            for kind in ('geosite', 'geoip'):
                shutil.copyfile(active / (kind + '.dat'), candidate / (kind + '.dat'))
            write_json(candidate / 'manifest.json', manifest)
            Updater(runtime, group=active.stat().st_gid).promote(Bundle(candidate, manifest))
        return manifest['bundle_id']
    except VpnctlError:
        raise ActivationError('Active geodata conflicts with the requested policy; no pair was switched') from None
