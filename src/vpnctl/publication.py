from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from vpnctl.ansible import DeploymentError, run_playbook
from vpnctl.bundles import digest
from vpnctl.deployment import prepare_inventory
from vpnctl.node_runtime import ActivationError, verify_files
from vpnctl.profiles import access_list, export, ready_entries, select_access
from vpnctl.publication_runtime import check_response
from vpnctl.revisions import revision
from vpnctl.state import StateError, atomic_json, private_directory, read_private_json, sync_directory


REMOTE_ROOT = '/var/lib/vpnctl-publication'


def nginx_config(hosting, release_id, profiles):
    url = urlsplit(hosting.base_url)
    port = url.port or (443 if url.scheme == 'https' else 80)
    tls = ' ssl' if url.scheme == 'https' else ''
    lines = ['user www-data;', 'worker_processes 1;', f'pid {REMOTE_ROOT}/nginx.pid;', 'error_log /dev/null crit;',
             'events { worker_connections 128; }', 'http {', 'access_log off;', 'server_tokens off;', 'default_type application/json;',
             'server {', f'listen 0.0.0.0:{port}{tls};', f'listen [::]:{port}{tls};', f'server_name {json.dumps(url.hostname)};',
             'autoindex off;', 'log_not_found off;']
    if tls:
        lines.extend([f'ssl_certificate {json.dumps(hosting.tls_certificate)};', f'ssl_certificate_key {json.dumps(hosting.tls_key)};',
                      'ssl_protocols TLSv1.2 TLSv1.3;'])
    for credential, item in sorted(profiles.items()):
        lines.extend([f'location = {json.dumps(url.path + "/" + credential + ".json")} {{',
                      f'alias {json.dumps(REMOTE_ROOT + "/releases/" + release_id + "/" + credential + ".json")};',
                      'add_header Cache-Control "no-store" always;'])
        lines.extend(f'add_header {key} {json.dumps(value)} always;' for key, value in sorted(item['headers'].items()) if key != 'content-type')
        lines.append('}')
    lines.extend(['location / { return 404; }', '}', '}'])
    return ('\n'.join(lines) + '\n').encode()


def save_publication(directory, hosting, profiles, bodies):
    descriptor = {'hosting': asdict(hosting), 'profiles': profiles}
    release_id = digest(descriptor)
    contents = {credential + '.json': body for credential, body in bodies.items()}
    contents['nginx.conf'] = nginx_config(hosting, release_id, profiles)
    manifest = {'schema_version': 1, 'descriptor': descriptor,
                'files': {name: hashlib.sha256(content).hexdigest() for name, content in contents.items()}}
    private_directory(directory)
    destination = directory / release_id
    if destination.exists():
        if read_private_json(destination / 'manifest.json') != manifest:
            raise StateError('Saved publication manifest changed')
        try:
            verify_files(destination, manifest['files'])
        except ActivationError:
            raise StateError('Saved publication files changed') from None
        return release_id, destination, manifest
    with tempfile.TemporaryDirectory(prefix='.candidate-', dir=directory) as temporary:
        candidate = Path(temporary)
        for name, content in contents.items():
            path = candidate / name
            with path.open('xb') as stream:
                path.chmod(0o600)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        atomic_json(candidate / 'manifest.json', manifest)
        candidate.rename(destination)
        sync_directory(directory)
    return release_id, destination, manifest


def verify_response(url, expected):
    try:
        with urlopen(Request(url, headers={'Cache-Control': 'no-cache'}), timeout=15) as response:
            check_response(response.status, dict(response.headers.items()), response.read(4 * 1024 * 1024 + 1), expected)
    except (OSError, ValueError, ActivationError):
        raise DeploymentError('Published response failed body or required HTTP-header verification') from None


def deploy_publication(network, store, state, release_id, source, manifest, runner):
    hosting = network.publication
    generated = prepare_inventory(network, state)
    inventory = {'all': {'hosts': {hosting.node: generated['all']['hosts'][hosting.node]}}}
    result = runner(Path(__file__).resolve().parents[2] / 'ansible/publish.yml', inventory,
                    {'vpnctl_publication_source': str(source), 'vpnctl_publication_id': release_id,
                     'vpnctl_publication_root': REMOTE_ROOT}, store.directory)
    activation = result.nodes[hosting.node].activation or {}
    if result.returncode or not activation.get('success') or activation.get('release_id') != release_id:
        raise DeploymentError('Static publication did not pass activation checks')
    for key, expected in manifest['descriptor']['profiles'].items():
        verify_response(hosting.base_url + '/' + key + '.json', expected)


def publish(network, store, *, access_index=None, socks_port=10808, runner=run_playbook, engine=None):
    network = network.serving()
    hosting = network.publication
    if hosting is None:
        raise DeploymentError('Static publication is not configured')
    initial = store.read()
    credential = select_access(initial, access_index)
    selected = set(initial.get('publication', {}).get('profiles', {})) | {credential}
    exports = {key: export(network, store, access_index=index, socks_port=socks_port, engine=engine)
               for index, (key, _) in enumerate(access_list(initial), 1) if key in selected}
    exported = exports[credential]
    with store.lock():
        state = store.read()
        credential = select_access(state, access_index)
        ready_entries(network, state, credential)
        current = revision(network, state)
        if state['nodes'].get(hosting.node, {}).get('applied_release') != current or state['nodes'][hosting.node].get('error'):
            raise DeploymentError('Hosting node has not confirmed the current configuration')
        previous = state.get('publication', {})
        if previous and previous['base_url'] != hosting.base_url:
            raise DeploymentError('Changing an existing publication URL requires an explicit migration')
        selected = {key: item['profile_id'] for key, item in exports.items()}
        profiles, bodies = {}, {}
        for key, profile_id in selected.items():
            ready_entries(network, state, key)
            directory = store.directory / 'profiles' / profile_id
            manifest = read_private_json(directory / 'manifest.json')
            if digest(manifest) != profile_id or manifest.get('format') != 'xray-json' or manifest['config_revision'] != current:
                raise StateError('Publication requires full JSON profiles')
            try:
                verify_files(directory, manifest['files'])
            except ActivationError:
                raise StateError('Saved profile contents changed before publication') from None
            headers = read_private_json(directory / 'headers.json')
            if not headers.get('routing', '').startswith('happ://routing/onadd/'):
                raise StateError('Publication requires a bundled routing header')
            bodies[key] = (directory / 'config.json').read_bytes()
            profiles[key] = {'sha256': hashlib.sha256(bodies[key]).hexdigest(), 'headers': headers, 'profile_id': profile_id}
        release_id, source, manifest = save_publication(store.directory / 'publications', hosting, profiles, bodies)
        deploy_publication(network, store, state, release_id, source, manifest, runner)
        state['publication'] = {'release_id': release_id, 'base_url': hosting.base_url, 'node': hosting.node,
                                'profiles': selected, 'config_revision': current}
        if state.get('deployments', {}).get(current, {}).get('verified'):
            state['deployments'][current]['publication_id'] = release_id
        store.save(state)
        directory = store.directory / 'subscriptions'
        private_directory(directory)
        url_file = directory / (hashlib.sha256(credential.encode()).hexdigest() + '.json')
        atomic_json(url_file, {'url': hosting.base_url + '/' + credential + '.json'})
        report = {'success': True, 'release_id': release_id, 'profile_id': exported['profile_id'],
                  'url_file': str(url_file), 'profile_count': len(profiles), 'happ_verified': False}
        atomic_json(store.directory / 'publication-result.json', report)
        return report


def restore(network, store, release_id, *, runner=run_playbook):
    network = network.serving()
    from vpnctl.node_runtime import identity

    try:
        identity(release_id)
    except ActivationError:
        raise StateError('Invalid saved publication ID') from None
    if network.publication is None:
        raise DeploymentError('Static publication is not configured')
    if network.project_id != store.project_id:
        raise StateError('State belongs to a different project')
    with store.lock():
        state = store.read()
        source = store.directory / 'publications' / release_id
        manifest = read_private_json(source / 'manifest.json')
        descriptor = manifest['descriptor']
        if digest(descriptor) != release_id or descriptor['hosting'] != asdict(network.publication):
            raise StateError('Saved publication does not match the hosting configuration')
        try:
            verify_files(source, manifest['files'])
        except ActivationError:
            raise StateError('Saved publication files changed') from None
        active = {node.id for node in network.nodes if node.role == 'entry' and node.desired_state == 'active'}
        selected = {}
        for credential, item in descriptor['profiles'].items():
            try:
                identity(item['profile_id'])
            except ActivationError:
                raise StateError('Invalid saved profile identity') from None
            directory = store.directory / 'profiles' / item['profile_id']
            profile = read_private_json(directory / 'manifest.json')
            entries = set(profile.get('entries', ()))
            if digest(profile) != item['profile_id'] or profile['files'].get('config.json') != item['sha256'] or credential not in state['access'] or not entries or not entries <= active or any(
                    state['nodes'].get(node, {}).get('applied_release') != profile['config_revision'] or state['nodes'][node].get('error') for node in entries):
                raise DeploymentError('Restore the matching entry releases before rolling back publication')
            try:
                verify_files(directory, profile['files'])
            except ActivationError:
                raise StateError('Saved profile contents changed') from None
            if read_private_json(directory / 'headers.json') != item['headers']:
                raise StateError('Saved profile and publication metadata disagree')
            selected[credential] = item['profile_id']
        deploy_publication(network, store, state, release_id, source, manifest, runner)
        state['publication'] = {'release_id': release_id, 'base_url': network.publication.base_url, 'node': network.publication.node,
                                'profiles': selected, 'config_revision': None}
        store.save(state)
        report = {'success': True, 'release_id': release_id, 'profile_count': len(selected), 'restored': True}
        atomic_json(store.directory / 'publication-result.json', report)
        return report
