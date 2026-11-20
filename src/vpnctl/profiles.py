import base64
import hashlib
from ipaddress import collapse_addresses, ip_network
import json
import os
from pathlib import Path
import re
import tempfile
import time
from urllib.parse import quote, urlencode

from vpnctl.builtin_adapters import registry
from vpnctl.bundles import digest, verify_bundle
from vpnctl.geodata import providers, resource_url
from vpnctl.geodat import catalog
from vpnctl.node_runtime import ActivationError, verify_files
from vpnctl.revisions import revision
from vpnctl.state import StateError, atomic_json, private_directory, read_private_json, sync_directory
from vpnctl.xray import endpoint, material, outbound_flow, reality_options


HAPP_FINGERPRINT = 'safari'


def access_list(state):
    ordered = sorted(state['access'], key=lambda key: (state['access'][key].get('created_at', ''), key))
    return [(key, state['access'][key]) for key in ordered]


def select_access(state, index=None):
    items = access_list(state)
    if index is None and len(items) == 1:
        return items[0][0]
    if index is None or not 1 <= index <= len(items):
        raise StateError('Choose a saved access with --access-index; use access list to inspect available entries')
    return items[index - 1][0]


def ready_entries(network, state, credential):
    access = state['access'].get(credential)
    current = revision(network, state)
    if not access or access.get('status') != 'active' or access.get('config_revision') != current:
        raise StateError('Access is not fully activated for this configuration; apply it before exporting')
    scope = access.get('entries', 'all')
    entries = {node.id for node in network.nodes if node.role == 'entry' and node.desired_state == 'active'
               and (scope == 'all' or node.id in scope)}
    if not entries or set(access.get('activated_entries', ())) != entries or any(
            state['nodes'].get(node, {}).get('applied_release') != current or state['nodes'][node].get('error') for node in entries):
        raise StateError('Entry activation remains incomplete')
    return entries


def profile_geodata(network, store, state, entries):
    if network.geodata is None:
        return None, None
    bundle_id = state['nodes'][sorted(entries)[0]].get('active_geodata')
    if not isinstance(bundle_id, str) or not re.fullmatch('[0-9a-f]{64}', bundle_id):
        raise StateError('Entry has no verified geodata bundle')
    path = store.directory / 'geodata' / bundle_id
    manifest = read_private_json(path / 'manifest.json')
    if manifest.get('bundle_id') != bundle_id or digest({key: value for key, value in manifest.items() if key != 'bundle_id'}) != bundle_id:
        raise StateError('Saved geodata identity does not match its manifest')
    if manifest.get('policy_revision') != digest(network.policy.canonical()):
        raise StateError('Saved geodata belongs to a different policy')
    for kind in ('geosite', 'geoip'):
        source = getattr(network.geodata, kind)
        asset = manifest['files'][kind]
        if asset['provider'] != source.provider or asset['artifact'] != source.artifact or asset['categories'] != {k: list(v) for k, v in source.categories.items()}:
            raise StateError('Saved geodata does not match the configured source mapping')
    verify_bundle(path, manifest)
    return path, manifest


def portable_client(config, bundle_path, name):
    # Happ chooses the displayed endpoint from the first outbound and assigns its own TUN inbound tag.
    config['remarks'] = name
    outbounds = config['outbounds']
    outbounds.sort(key=lambda item: item['protocol'] != 'vless')
    for outbound in outbounds:
        if outbound['protocol'] == 'vless':
            outbound['streamSettings']['realitySettings']['fingerprint'] = HAPP_FINGERPRINT
    for rule in config['routing']['rules']:
        if rule.get('outboundTag') == 'dns-handler':
            rule.pop('inboundTag', None)
    if not bundle_path:
        return config
    # Happ can start with an empty or filtered local geodata catalog after import.
    for kind, fields in (
        ('geosite', [(rule, 'domain') for rule in config['routing']['rules']]
         + [(server, 'domains') for server in config['dns']['servers'] if isinstance(server, dict)]
         + [(rule, 'domain') for outbound in outbounds if outbound['protocol'] == 'dns'
            for rule in outbound['settings'].get('rules', [])]),
        ('geoip', [(rule, 'ip') for rule in config['routing']['rules']]),
    ):
        prefix = f'ext:{kind}.dat:'
        names = {value[len(prefix):] for obj, key in fields for value in obj.get(key, []) if value.startswith(prefix)}
        if not names:
            continue
        entries = catalog(kind, (bundle_path / (kind + '.dat')).read_bytes())
        expanded = {}
        for category in names:
            entry = entries[category]
            if kind == 'geosite':
                values = [('keyword:', 'regexp:', 'domain:', 'full:')[d.type] + d.value for d in entry.domain]
            else:
                nets = [ip_network((bytes(c.ip), c.prefix)) for c in entry.cidr]
                values = [str(net) for version in (4, 6)
                          for net in collapse_addresses(n for n in nets if n.version == version)]
            expanded[prefix + category] = values
        for obj, key in fields:
            if key in obj:
                obj[key] = list(dict.fromkeys(item for v in obj[key] for item in expanded.get(v, [v])))
    return config


def happ_headers(network, bundle, updated):
    routing = {'Name': network.project_id, 'GlobalProxy': 'true', 'DomainStrategy': 'AsIs', 'FakeDNS': 'false',
               'RemoteDNSType': 'DoU', 'RemoteDNSIP': '198.18.0.2', 'RemoteDNSDomain': '',
               'DomesticDNSType': 'DoU', 'DomesticDNSIP': '198.18.0.2', 'DomesticDNSDomain': '',
               'LastUpdated': str(updated), 'Geoipurl': '', 'Geositeurl': '',
               'DirectSites': [], 'DirectIp': [], 'ProxySites': [], 'ProxyIp': [], 'BlockSites': [], 'BlockIp': []}
    if bundle:
        for kind, field in (('geoip', 'Geoipurl'), ('geosite', 'Geositeurl')):
            source = getattr(network.geodata, kind)
            routing[field] = resource_url(providers.get(source).client_url(source, bundle['files'][kind]),
                                          allow_http=all(node.provider == 'lima' for node in network.nodes))
    encoded = base64.b64encode(json.dumps(routing, separators=(',', ':')).encode()).decode()
    return {'content-type': 'application/json', 'routing': 'happ://routing/onadd/' + encoded,
            'dns-from-json-enable': 'false', 'socks-auth-mode': 'from-json', 'tun-enable': 'true', 'tun-type': 'default'}


def vless_uri(network, connection, state, credential):
    saved = material(state, connection)
    _, name = reality_options(connection)
    host = endpoint(network, connection, state, client=True)
    if ':' in host:
        host = '[' + host + ']'
    parameters = {'encryption': 'none', 'security': 'reality', 'type': 'tcp', 'flow': outbound_flow(network),
                  'sni': name, 'fp': HAPP_FINGERPRINT, 'pbk': saved['public_key'], 'sid': saved['short_id']}
    return f'vless://{credential}@{host}:{connection.port}?{urlencode(parameters)}#{quote(connection.id, safe="")}'


def export(network, store, *, access_index=None, output=None, format='xray-json', connection_id=None, socks_port=10808, engine=None):
    network = network.serving()
    if network.project_id != store.project_id:
        raise StateError('State belongs to a different project')
    if format not in {'xray-json', 'vless-uri'} or not 1 <= socks_port <= 65535:
        raise StateError('Unsupported export format or SOCKS port')
    registry.validate(network, export_format=format)
    with store.lock():
        state = store.read()
        credential = select_access(state, access_index)
        entries = ready_entries(network, state, credential)
        links = [link for link in network.connections if link.node in entries and link.kind == 'client']
        if not links or {link.adapter for link in links} != {'xray'}:
            raise StateError('Profile export requires compatible Xray entry connections')
        if connection_id is not None and format != 'vless-uri':
            raise StateError('A single connection is only valid for diagnostic URI export')
        adapter = registry.get('xray')
        bundle_path, bundle = profile_geodata(network, store, state, entries)
        contents = {}
        headers = {}
        if format == 'vless-uri':
            connection = next((link for link in links if link.id == connection_id), None)
            if connection is None:
                raise StateError('Diagnostic URI export requires --connection naming a permitted entry listener')
            contents['access.txt'] = (vless_uri(network, connection, state, credential) + '\n').encode()
        else:
            config = adapter.client_config(network, None, state, credential, socks_port=socks_port)
            portable_client(config, bundle_path, network.project_id)
            contents['config.json'] = (json.dumps(config, sort_keys=True, separators=(',', ':')) + '\n').encode()
            headers = happ_headers(network, None, 0)
        fingerprint = digest({'files': {name: hashlib.sha256(value).hexdigest() for name, value in contents.items()}, 'headers': headers,
                              'bundle_id': bundle['bundle_id'] if bundle else None})
        previous = state['access'][credential].get('export', {})
        updated = previous['last_updated'] if previous.get('fingerprint') == fingerprint else max(int(time.time()), previous.get('last_updated', 0) + 1)
        if format == 'xray-json':
            contents['headers.json'] = (json.dumps(happ_headers(network, None, updated), sort_keys=True, indent=2) + '\n').encode()
        manifest = {'schema_version': 1, 'format': format, 'config_revision': revision(network, state), 'last_updated': updated,
                    'entries': sorted(entries),
                    'full_policy': format == 'xray-json', 'http_metadata_required': format == 'xray-json', 'happ_verified': False,
                    'bundle_id': bundle['bundle_id'] if bundle else None,
                    'files': {name: hashlib.sha256(value).hexdigest() for name, value in contents.items()}}
        profile_id = digest(manifest)
        directory = output or store.directory / 'profiles'
        private_directory(directory)
        destination = directory / profile_id
        with tempfile.TemporaryDirectory(prefix='.candidate-', dir=directory) as temporary:
            candidate = Path(temporary)
            for name, content in contents.items():
                path = candidate / name
                with path.open('xb') as stream:
                    path.chmod(0o600)
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
            if format == 'xray-json':
                adapter.validate_config(engine or store.directory / 'tools/xray', candidate / 'config.json', geodata=bundle_path)
            atomic_json(candidate / 'manifest.json', manifest)
            if destination.exists():
                if read_private_json(destination / 'manifest.json') != manifest:
                    raise StateError('Saved profile manifest was modified')
                try:
                    verify_files(destination, manifest['files'])
                except ActivationError:
                    raise StateError('Saved profile contents were modified') from None
            else:
                candidate.rename(destination)
                sync_directory(directory)
        state['access'][credential]['export'] = {'profile_id': profile_id, 'fingerprint': fingerprint, 'last_updated': updated}
        store.save(state)
        return {'profile_id': profile_id, 'directory': str(destination), 'format': format, 'full_policy': manifest['full_policy'],
                'http_metadata_required': manifest['http_metadata_required'], 'happ_verified': False}
