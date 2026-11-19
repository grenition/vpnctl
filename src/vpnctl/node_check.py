"""Read the active deployment and probe its recorded paths on a managed node."""
from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import subprocess


def observe(root=Path('/etc/vpnctl'), data=Path('/var/lib/vpnctl'), unit='vpnctl-xray'):
    process = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=5)
    result = {'service': process.stdout.strip(), 'paths': []}
    if not (root / 'node_runtime.py').is_file():
        return result
    runtime = runpy.run_path(str(root / 'node_runtime.py'))
    read = runtime['read_json']
    node = runtime['Runtime'](root, data, None)
    pair = node.current()
    if not pair:
        return result
    result.update(pair)
    release = root / 'releases' / pair['release_id']
    manifest = read(release / 'manifest.json')
    if runtime['digest'](manifest) != pair['release_id']:
        raise ValueError('Invalid release')
    version = manifest['engine_version']
    service = runtime['Service'](Path('/usr/local/lib/vpnctl/xray') / version / 'xray', unit)
    result.update(config_revision=manifest['config_revision'], engine_version=version)
    bundle = None
    control = node.control()
    last = control.get('updated_at')
    if (root / 'update-status.json').exists():
        last = read(root / 'update-status.json').get('last_success_at') or last
    result['geodata'] = {'hold': control['hold'], 'reason': control.get('reason'), 'versions': {},
                         'last_success_at': last, 'age_seconds': None}
    if last:
        result['geodata']['age_seconds'] = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()))
    if pair['bundle_id']:
        bundle = data / 'geodata' / pair['bundle_id']
        assets = read(bundle / 'manifest.json')
        result['geodata']['versions'] = {kind: assets['files'][kind]['version'] for kind in ('geosite', 'geoip')}
    for probe in manifest['health']:
        status = 'not-run'
        reason = 'service inactive'
        if result['service'] == 'active':
            try:
                service.healthy(release, {'health': [probe]}, bundle)
                status, reason = 'passed', None
            except runtime['ActivationError']:
                status, reason = 'failed', 'end-to-end request failed'
        result['paths'].append({'id': runtime['digest'](probe), 'status': status, 'reason': reason})
    if node.current() != pair:
        raise ValueError('Active deployment changed during check')
    return result


if __name__ == '__main__':
    print(json.dumps(observe()))
