import json

from vpnctl import __version__
from vpnctl.bundles import digest
from vpnctl.network import parse_network
from vpnctl.node_runtime import ActivationError, identity
from vpnctl.state import StateError, atomic_json, private_directory, read_private_json


def saved_network(value):
    value = dict(value)
    for key in ('geodata', 'failover', 'publication'):
        if value.get(key) is None:
            value.pop(key, None)
    value['nodes'] = [dict(node) for node in value['nodes']]
    for node in value['nodes']:
        if node.get('ssh') is None:
            node.pop('ssh', None)
        else:
            node['ssh'] = {key: item for key, item in node['ssh'].items() if item is not None}
    if value.get('publication'):
        value['publication'] = {key: item for key, item in value['publication'].items() if item is not None}
    return parse_network(value)


def save_snapshot(store, network, state, config_revision, releases, bundle, inventory):
    snapshot = {'schema_version': 1, 'cli_version': __version__, 'config_revision': config_revision, 'network': network.canonical(),
                'access': {key: {'entries': value.get('entries', 'all')} for key, value in state['access'].items()},
                'releases': {node: value.id for node, value in releases.items()},
                'bundle_id': bundle.manifest['bundle_id'] if bundle else None,
                'administration': {node: {'public_key': host['vpnctl_base_admin_public_key'], 'cidrs': host['vpnctl_base_admin_cidrs']}
                                   for node, host in inventory['all']['hosts'].items()}}
    directory = store.directory / 'deployments'
    private_directory(directory)
    path = directory / (config_revision + '.json')
    if path.exists():
        previous = read_private_json(path)
        previous.setdefault('cli_version', '0.1.0')
        current = json.loads(json.dumps(snapshot))
        if {key: value for key, value in previous.items() if key != 'administration'} != {key: value for key, value in current.items() if key != 'administration'}:
            raise StateError('Saved deployment snapshot differs from its configuration revision')
        if previous['administration'] != current['administration']:
            atomic_json(path, snapshot)
    else:
        atomic_json(path, snapshot)
    current = store.read()
    current.setdefault('deployments', {}).setdefault(config_revision, {'verified': False, 'publication_id': None})
    store.save(current)


def load_snapshot(store, config_revision):
    try:
        identity(config_revision)
    except ActivationError:
        raise StateError('Rollback requires a saved configuration revision') from None
    state = store.read()
    if not state.get('deployments', {}).get(config_revision, {}).get('verified'):
        raise StateError('Rollback requires a previously verified deployment')
    snapshot = read_private_json(store.directory / 'deployments' / (config_revision + '.json'))
    network = saved_network(snapshot['network'])
    expected = digest({'network': snapshot['network'], 'access': snapshot['access'], 'cli_version': snapshot.get('cli_version', '0.1.0')})
    if network.project_id != store.project_id or snapshot.get('schema_version') != 1 or snapshot.get('config_revision') != config_revision or expected != config_revision:
        raise StateError('Saved deployment identity changed')
    if set(snapshot['releases']) != {node.id for node in network.nodes}:
        raise StateError('Saved deployment is missing node releases')
    return network, snapshot
