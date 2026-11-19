from concurrent.futures import ThreadPoolExecutor
from importlib.resources import files
import json
import shlex
import subprocess

from vpnctl.bundles import digest
from vpnctl.errors import VpnctlError
from vpnctl.network import SSH
from vpnctl.revisions import revision


def observe(node, state, timeout):
    ssh = SSH(**state['resources'][node.id]['ssh']) if node.provider == 'lima' else node.ssh
    if not ssh or not ssh.known_hosts_file:
        raise ValueError('Missing management parameters')
    user = state['nodes'].get(node.id, {}).get('admin_user', ssh.user)
    command = ['ssh', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
               '-o', 'GlobalKnownHostsFile=/dev/null', '-o', f'UserKnownHostsFile={shlex.quote(ssh.known_hosts_file)}',
               '-o', f'ConnectTimeout={timeout}', '-p', str(ssh.port)]
    if ssh.identity_file:
        command.extend(['-i', ssh.identity_file])
    command.extend(['--', f'{user}@{ssh.host}', f'sudo -n timeout -k 1 {timeout}s python3 -'])
    result = subprocess.run(command, input=files('vpnctl').joinpath('node_check.py').read_bytes(),
                            capture_output=True, timeout=timeout + 2, check=True)
    return json.loads(result.stdout)


def check(network, store, *, timeout=45, observer=None):
    network = network.serving()
    if not 1 <= timeout <= 600:
        raise VpnctlError('Check timeout must be between 1 and 600 seconds per node')
    observer = observer or observe
    state = store.read()
    desired = revision(network, state)

    def inspect(node):
        reason = 'no matching probe in the active release'
        try:
            actual = observer(node, state, timeout)
        except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
            actual = {}
            reason = 'management connection or node inspection unavailable'
        observed = {item['id']: item for item in actual.get('paths', [])}
        paths = []
        for item in network.checks:
            if item.node == node.id:
                probe = observed.get(digest({'url': item.url, 'expect': item.expect}), {})
                paths.append({'route': item.route, 'status': probe.get('status', 'not-run'), 'reason': probe.get('reason', reason)})
        service = actual.get('service', 'unknown')
        success = (service == 'active' and actual.get('config_revision') == desired and bool(paths)
                   and all(p['status'] == 'passed' for p in paths))
        return node.id, {'success': success, 'management': 'passed' if actual else 'not-run', 'service': service,
                         'config_revision': actual.get('config_revision'), 'desired_revision': desired,
                         'engine_version': actual.get('engine_version'), 'active_bundle': actual.get('bundle_id'),
                         'geodata': actual.get('geodata'), 'paths': paths,
                         'reason': None if actual else reason}

    with ThreadPoolExecutor(max_workers=8) as workers:
        nodes = dict(workers.map(inspect, (node for node in network.nodes if node.desired_state == 'active')))
    return {'success': bool(nodes) and all(item['success'] for item in nodes.values()), 'nodes': nodes}


def format_check(report):
    lines = []
    for node, item in report['nodes'].items():
        lines.append(f"{node}: {'passed' if item['success'] else 'incomplete or failed'}; service={item['service']}; management={item['management']}")
        if item['reason']:
            lines.append('  ' + item['reason'])
        if item['config_revision'] and item['config_revision'] != item['desired_revision']:
            lines.append('  active configuration differs from desired revision')
        geo = item['geodata']
        if geo:
            lines.append(f"  geosite={geo['versions'].get('geosite')} geoip={geo['versions'].get('geoip')} "
                         f"age_seconds={geo['age_seconds']} hold={geo['hold']} reason={geo['reason']}")
        for probe in item['paths']:
            lines.append(f"  {probe['route']}: {probe['status']}" + (f" ({probe['reason']})" if probe['reason'] else ''))
    return '\n'.join(lines)
