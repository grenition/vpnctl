import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import grp
import json
import os
from pathlib import Path
import shutil
import tempfile

from vpnctl.bundles import fetch_json, prepare_bundle, resolve_assets, retrieve
from vpnctl.errors import VpnctlError
from vpnctl.node_runtime import ActivationError, Runtime, Service, digest, read_json, secure, sync, verify_files, write_json
from vpnctl.snapshots import saved_network


class Updater:
    def __init__(self, runtime, *, group=None, metadata=fetch_json, download=retrieve):
        self.runtime = runtime
        self.group = os.getgid() if group is None else group
        self.metadata = metadata
        self.download = download

    def promote(self, bundle):
        directory = self.runtime.data / 'geodata'
        directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        secure(directory, directory=True)
        destination = directory / bundle.manifest['bundle_id']
        if destination.exists():
            if read_json(destination / 'manifest.json') != bundle.manifest:
                raise ActivationError('Saved node geodata manifest changed')
            verify_files(destination, {kind + '.dat': value['sha256'] for kind, value in bundle.manifest['files'].items()})
            return
        with tempfile.TemporaryDirectory(prefix='.candidate-', dir=directory) as temporary:
            candidate = Path(temporary)
            shutil.copytree(bundle.path, candidate, dirs_exist_ok=True)
            for path in (candidate, *candidate.iterdir()):
                os.chown(path, -1, self.group)
                path.chmod(0o750 if path.is_dir() else 0o640)
                sync(path)
            candidate.rename(destination)
            sync(directory)

    def record(self, result):
        previous = self.runtime.root / 'update-status.json'
        last_success = read_json(previous).get('last_success_at') if previous.exists() else None
        checked_at = datetime.now(timezone.utc).isoformat()
        result = result | {'checked_at': checked_at,
                           'last_success_at': checked_at if result['success'] and not result.get('skipped') else last_success}
        write_json(self.runtime.root / 'update-status.json', result)
        return result

    def run(self):
        with self.runtime.lock():
            self.runtime.recover()
            pair = self.runtime.current()
            if pair is None:
                return self.record({'success': True, 'changed': False, 'skipped': 'no-active-release'})
            if self.runtime.control()['hold']:
                return self.record({'success': True, 'changed': False, 'skipped': 'held-after-rollback', **pair, **self.runtime.observed()})
            release, manifest, geodata = self.runtime.release(**pair)
            if not manifest.get('geodata_updates'):
                return self.record({'success': True, 'changed': False, 'skipped': 'updates-disabled', **pair})
            network = saved_network(read_json(release / 'update.json'))
            if network.geodata is None or digest(asdict(network.policy)) != manifest['policy_revision']:
                raise ActivationError('Update policy does not match the active release')
            try:
                resolved = resolve_assets(network, self.metadata)
                active = read_json(geodata / 'manifest.json') if geodata else None
                same_files = active and all(
                    all(active['files'][kind][key] == resolved[1]['files'][kind][key] for key in ('sha256', 'format', 'categories'))
                    for kind in ('geosite', 'geoip'))
                if resolved[1]['bundle_id'] == pair['bundle_id'] or same_files:
                    return self.record({'success': True, 'changed': False, 'available_bundle_id': resolved[1]['bundle_id'], **pair})
                def validate(candidate):
                    self.runtime.service.validate(release, manifest, candidate)
                bundle = prepare_bundle(network, self.runtime.data / 'downloads', validate,
                                        metadata=self.metadata, download=self.download, resolved=resolved)
                self.promote(bundle)
                return self.record(self.runtime.activate_locked(pair['release_id'], bundle.manifest['bundle_id'], operation='update'))
            except (VpnctlError, ActivationError, OSError, ValueError, KeyError, TypeError):
                self.record({'success': False, 'changed': False, 'error': 'Geodata candidate was not activated', **pair})
                raise


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, default=Path('/etc/vpnctl'))
    parser.add_argument('--data', type=Path, default=Path('/var/lib/vpnctl'))
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--unit', default='vpnctl-xray')
    args = parser.parse_args(argv)
    try:
        runtime = Runtime(args.root, args.data, Service(args.engine, args.unit))
        result = Updater(runtime, group=grp.getgrnam('vpnxray').gr_gid).run()
    except (VpnctlError, ActivationError, OSError, ValueError, KeyError, TypeError):
        result = {'success': False, 'error': 'Node geodata update did not complete; the active pair remains recorded on the node'}
    print(json.dumps(result, sort_keys=True))
    return 0 if result['success'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
