from vpnctl.resources import PLAYBOOKS
from pathlib import Path

from vpnctl.ansible import DeploymentError, run_playbook
from vpnctl.builtin_adapters import registry
from vpnctl.bundles import Bundle, digest, verify_bundle
from vpnctl.deployment import activate_releases, prepare_inventory
from vpnctl.node_runtime import ActivationError, identity, verify_files
from vpnctl.releases import Release
from vpnctl.snapshots import load_snapshot
from vpnctl.state import StateError, atomic_json, read_private_json


def rollback(network, store, config_revision, *, runner=run_playbook, engine=None):
    if network.project_id != store.project_id:
        raise StateError('State belongs to a different project')
    with store.lock():
        target, snapshot = load_snapshot(store, config_revision)
        state = store.read()
        available = {(node.id, node.role, node.provider) for node in network.nodes if node.desired_state == 'active'}
        if any((node.id, node.role, node.provider) not in available for node in target.nodes):
            raise DeploymentError('Rollback requires every saved node to remain active in the topology')
        publication_id = state['deployments'][config_revision].get('publication_id')
        if state.get('publication') and not publication_id:
            raise DeploymentError('Rollback has no matching saved publication; no nodes were changed')
        bundles = {}
        releases = {}
        try:
            for node, release_id in snapshot['releases'].items():
                bundle = None
                bundle_id = snapshot.get('bundles', {}).get(node, snapshot['bundle_id'])
                if bundle_id:
                    bundle_path = store.directory / 'geodata' / identity(bundle_id)
                    manifest = read_private_json(bundle_path / 'manifest.json')
                    if manifest['bundle_id'] != bundle_id or digest({key: value for key, value in manifest.items() if key != 'bundle_id'}) != bundle_id:
                        raise StateError('Saved rollback geodata identity changed')
                    verify_bundle(bundle_path, manifest)
                    bundle = Bundle(bundle_path, manifest)
                bundles[node] = bundle
                directory = store.directory / 'releases' / identity(release_id)
                manifest = read_private_json(directory / 'manifest.json')
                if digest(manifest) != release_id or manifest['config_revision'] != config_revision:
                    raise StateError('Saved node release differs from its deployment snapshot')
                verify_files(directory, manifest['files'])
                connection = next(link for link in target.connections if link.node == node)
                adapter = registry.get(connection.adapter)
                for name in ('config.json', 'check.json'):
                    adapter.validate_config(engine or store.directory / 'tools' / adapter.name, directory / name,
                                            geodata=bundle.path if bundle else None)
                releases[node] = Release(release_id, directory, manifest)
        except ActivationError:
            raise StateError('Saved rollback artifacts failed verification') from None
        generated = prepare_inventory(target, state, administration=snapshot['administration'])
        playbooks = PLAYBOOKS
        preflight = runner(playbooks / 'rollback-preflight.yml', generated, {}, store.directory)
        if preflight.returncode:
            report = {'success': False, 'config_revision': config_revision, 'phase': 'preflight',
                      'nodes': {node: {'success': value.status == 'success', 'error': None if value.status == 'success' else 'Required rollback node is unavailable'}
                                for node, value in preflight.nodes.items()}}
            atomic_json(store.directory / 'rollback-result.json', report)
            return report
        report = activate_releases(target, store, config_revision, generated, releases, None, playbooks, runner,
                                   prepare=False, credentials=set(snapshot['access']), report_name='rollback-result.json',
                                   operation='rollback', bundles=bundles)
        if report['success']:
            state = store.read()
            state['active_deployment'] = config_revision
            store.save(state)
    if report['success'] and publication_id:
        from vpnctl.publication import restore

        try:
            report['publication'] = restore(target, store, publication_id, runner=runner)
        except (DeploymentError, StateError, OSError):
            report['success'] = False
            report['publication'] = {'success': False, 'error': 'Servers restored but publication remains unconfirmed'}
        atomic_json(store.directory / 'rollback-result.json', report)
    return report
