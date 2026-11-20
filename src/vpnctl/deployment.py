from vpnctl.resources import PLAYBOOKS
from dataclasses import asdict
from ipaddress import ip_address, ip_interface, ip_network
import json
from pathlib import Path
import socket
import tempfile
from urllib.parse import urlsplit

from vpnctl.ansible import DeploymentError, NodeResult, RunResult, inventory, run_playbook
from vpnctl.access import record_activation
from vpnctl.builtin_adapters import registry
from vpnctl.bundles import collect_bundle, digest, prepare_controller_bundle
from vpnctl.errors import VpnctlError
from vpnctl.node_runtime import ActivationError
from vpnctl.network import SSH
from vpnctl.node_package import build_package
from vpnctl.releases import save_release
from vpnctl.retirement import begin_transitions, finish_transitions, grace_listeners
from vpnctl.revisions import record_result, revision, stage_desired
from vpnctl.snapshots import save_snapshot, verify_snapshot
from vpnctl.state import atomic_json


def management_inventory(network, state, *, bootstrap_users=None):
    try:
        parameters = {node.id: SSH(**state['resources'][node.id]['ssh']) for node in network.nodes if node.provider == 'lima'}
    except (KeyError, TypeError):
        raise DeploymentError('Lima resources are missing; run lab up before apply') from None
    users = dict(bootstrap_users or {})
    users.update({key: record['admin_user'] for key, record in state['nodes'].items() if record.get('admin_user')})
    return inventory(network, parameters, users=users)


def prepare_inventory(network, state, *, public_key=None, admin_cidrs=(), administration=None, bootstrap_users=None):
    generated = management_inventory(network, state, bootstrap_users=bootstrap_users)
    for node in network.nodes:
        host = generated['all']['hosts'][node.id]
        ssh = SSH(**state['resources'][node.id]['ssh']) if node.provider == 'lima' else node.ssh
        ssh = ssh.local_paths()
        saved_admin = (administration or {}).get(node.id, {})
        key = public_key or (Path(ssh.identity_file + '.pub') if ssh.identity_file else None)
        key_text = public_key.read_text() if public_key else saved_admin.get('public_key') or (key.read_text() if key else None)
        if not key_text:
            raise DeploymentError('Apply requires an administrative public key file')
        cidrs = list(admin_cidrs) or saved_admin.get('cidrs', [])
        if not cidrs and node.provider == 'lima':
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect((ssh.host, ssh.port))
                cidrs = [probe.getsockname()[0] + '/32', str(ip_interface(state['resources']['lab-network']['gateway']).network)]
        if not cidrs:
            raise DeploymentError('SSH nodes require explicit administrative CIDRs')
        try:
            cidrs = [str(ip_network(value)) for value in cidrs]
        except ValueError:
            raise DeploymentError('Administrative CIDRs must be canonical IP networks') from None
        listeners = []
        if network.publication and network.publication.node == node.id:
            url = urlsplit(network.publication.base_url)
            sources = cidrs if node.provider == 'lima' else ['0.0.0.0/0', '::/0']
            listeners.extend({'port': str(url.port or (443 if url.scheme == 'https' else 80)), 'proto': 'tcp', 'source': source} for source in sources)
        for connection in network.connections:
            if connection.node != node.id:
                continue
            if connection.kind == 'client':
                sources = ['0.0.0.0/0', '::/0']
            else:
                sources = []
                for source_id in connection.sources:
                    source = next(item for item in network.nodes if item.id == source_id)
                    addresses = source.addresses or (state['resources'][source_id]['addresses']['mesh'],)
                    sources.extend(str(ip_network(ip_address(value))) for value in addresses)
            listeners.extend({'port': str(connection.port), 'proto': 'tcp', 'source': source} for source in sources)
        host.update(vpnctl_base_admin_public_key=key_text, vpnctl_base_admin_cidrs=cidrs,
                    vpnctl_base_ssh_port=ssh.port, vpnctl_base_listeners=listeners)
    return generated


def apply(network, store, *, public_key=None, admin_cidrs=(), playbooks=None, engine=None, runner=run_playbook, grace_seconds=86400, bootstrap_users=None):
    if network.project_id != store.project_id:
        raise DeploymentError('State belongs to a different project')
    requested = network
    network = requested.serving()
    registry.validate(network, export_format=None)
    if not network.nodes:
        raise DeploymentError('Apply requires at least one serving node')
    selected = {}
    for node in network.nodes:
        connections = sorted((connection for connection in network.connections if connection.node == node.id), key=lambda item: item.id)
        if not connections or len({connection.adapter for connection in connections}) != 1:
            raise DeploymentError(f'Node {node.id}: one server adapter with at least one listener is required')
        selected[node.id] = connections[0]
        required = {'foreign'} if node.role == 'exit' else {'russian'} | ({'foreign'} if any(node.id in connection.sources for connection in network.connections) else set())
        if required - {check.route for check in network.checks if check.node == node.id}:
            raise DeploymentError(f'Node {node.id}: checks must cover every required traffic path')
    playbooks = playbooks or PLAYBOOKS
    with store.lock():
        begin_transitions(requested, store, grace_seconds)
        state = store.read()
        desired = revision(network, state)
        generated = prepare_inventory(network, state, public_key=public_key, admin_cidrs=admin_cidrs, bootstrap_users=bootstrap_users)
        desired_firewall = {node: list(host['vpnctl_base_listeners']) for node, host in generated['all']['hosts'].items()}
        grace_listeners(store, state, requested, generated)
        for name in sorted({connection.adapter for connection in network.connections}):
            state = registry.get(name).prepare_secrets(store, network)
        bundle = None
        configs = {}
        for node_id, connection in selected.items():
            adapter = registry.get(connection.adapter)
            output = adapter.generate(network, connection, state)
            configs[node_id] = (json.loads(next(item.content for item in output.artifacts if item.path == 'config.json')),
                                adapter.health_config(network, connection, state), output.engine_version)
        def validate_all(geodata):
            path = store.directory / 'validation.json'
            try:
                for node_id, (config, check, _) in configs.items():
                    adapter = registry.get(selected[node_id].adapter)
                    for item in (config, check):
                        atomic_json(path, item)
                        adapter.validate_config(engine or store.directory / 'tools' / adapter.name, path, geodata=geodata)
            finally:
                path.unlink(missing_ok=True)
        if network.geodata:
            bundle = prepare_controller_bundle(network, store.directory / 'geodata', validate_all)
        else:
            validate_all(None)
        releases = {}
        for node_id, (config, check, version) in configs.items():
            health = [item.probe() for item in network.checks if item.node == node_id]
            releases[node_id] = save_release(store.directory / 'releases', config, check, engine_version=version,
                                            config_revision=desired, policy_revision=digest(network.policy.canonical()),
                                            health=health, geodata_required=network.geodata is not None,
                                            updates=network.canonical() if network.geodata else None)
        save_snapshot(store, network, state, desired, releases, bundle, generated)
        report = activate_releases(network, store, desired, generated, releases, bundle, playbooks, runner)
        if report['success']:
            verify_snapshot(store, desired)
        finish_transitions(requested, store, report, runner)
        if any(node.desired_state == 'absent' for node in requested.nodes):
            final_hosts = {key: dict(host, vpnctl_base_listeners=list(desired_firewall[key]))
                           for key, host in generated['all']['hosts'].items()}
            grace_listeners(store, store.read(), requested, {'all': {'hosts': final_hosts}})
            for key, host in final_hosts.items():
                if host['vpnctl_base_listeners'] == generated['all']['hosts'][key]['vpnctl_base_listeners']:
                    continue
                result = runner(playbooks / 'firewall.yml', {'all': {'hosts': {key: host}}}, {}, store.directory)
                if result.returncode:
                    report['nodes'][key].update(success=False, error='Retired ingress firewall cleanup failed')
                    report['success'] = False
        atomic_json(store.directory / 'apply-result.json', report)
        return report


def activate_releases(network, store, desired, generated, releases, bundle, playbooks, runner, *,
                      prepare=True, credentials=None, report_name='apply-result.json', operation='apply', bundles=None):
    package = build_package(store.directory / 'node-tools') if any(item.manifest.get('geodata_updates') for item in releases.values()) else None
    stage_desired(store, network, desired)
    report = {'config_revision': desired, 'nodes': {}, 'success': True}
    ready = set()
    def invoke(playbook, hosts, variables):
        try:
            return runner(playbooks / playbook, hosts, variables, store.directory)
        except DeploymentError:
            return RunResult('failed', 1, {node: NodeResult(status='failed', failures=1) for node in hosts['all']['hosts']})
    for node in sorted(network.nodes, key=lambda item: (item.role != 'exit', item.id)):
        dependencies = {connection.node for connection in network.connections if node.id in connection.sources}
        error = None
        outcome = {}
        observed = {}
        selected_bundle = (bundles or {}).get(node.id, bundle)
        one = {'all': {'hosts': {node.id: generated['all']['hosts'][node.id]}}}
        if dependencies - ready:
            error = 'A required exit did not pass activation checks'
        else:
            preparation = invoke('prepare.yml' if prepare else 'firewall.yml', one, {'vpnctl_base_preserve_listeners': True})
            outcome['prepare'] = asdict(preparation.nodes[node.id])
            if preparation.returncode:
                error = 'Node preparation failed'
            else:
                one['all']['hosts'][node.id]['ansible_user'] = 'vpnadmin'
                state = store.read()
                state['nodes'][node.id]['admin_user'] = 'vpnadmin'
                store.save(state)
                for peer in network.nodes:
                    if peer.ssh and peer.ssh.via == node.id:
                        updated = inventory(network, users={node.id: 'vpnadmin'}, only=peer.id)
                        generated['all']['hosts'][peer.id]['ansible_ssh_common_args'] = updated['all']['hosts'][peer.id]['ansible_ssh_common_args']
                variables = {'vpnctl_release_source': str(releases[node.id].path), 'vpnctl_release_id': releases[node.id].id,
                             'vpnctl_release_updates': bool(releases[node.id].manifest.get('geodata_updates')),
                             'vpnctl_release_operation': operation}
                timer = {'vpnctl_geodata_enabled': variables['vpnctl_release_updates']}
                if timer['vpnctl_geodata_enabled']:
                    timer.update(vpnctl_geodata_package_id=package[0], vpnctl_geodata_package_source=str(package[1]),
                                 vpnctl_geodata_interval=network.geodata.update_interval_seconds,
                                 vpnctl_geodata_jitter=network.geodata.update_jitter_seconds)
                    setup = invoke('geodata.yml', one, timer | {'vpnctl_geodata_start_timer': False})
                    outcome['geodata_runtime'] = asdict(setup.nodes[node.id])
                    if setup.returncode:
                        error = 'Geodata runtime installation failed'
                    variables['vpnctl_release_package_id'] = package[0]
                if selected_bundle:
                    variables['vpnctl_release_bundle'] = {'id': selected_bundle.manifest['bundle_id'], 'path': str(selected_bundle.path)}
                if error is None:
                    with tempfile.TemporaryDirectory(prefix='.observed-', dir=store.directory) as temporary:
                        variables['vpnctl_release_observed_directory'] = temporary
                        activation = invoke('apply.yml', one, variables)
                        outcome['activate'] = asdict(activation.nodes[node.id])
                        observed = activation.nodes[node.id].activation or {}
                        if activation.returncode or not observed.get('success') or observed.get('release_id') != releases[node.id].id:
                            error = 'Node activation or path verification failed'
                        elif selected_bundle and observed.get('bundle_id') != selected_bundle.manifest['bundle_id']:
                            try:
                                collect_bundle(Path(temporary), store.directory / 'geodata', observed.get('bundle_id'))
                            except (VpnctlError, ActivationError, OSError, ValueError, KeyError, TypeError):
                                error = 'Active geodata snapshot could not be verified'
                if error is None:
                    firewall = invoke('firewall.yml', one, {})
                    outcome['firewall'] = asdict(firewall.nodes[node.id])
                    if firewall.returncode:
                        error = 'Firewall reconciliation failed after activation'
                    else:
                        update = invoke('geodata.yml', one, timer)
                        outcome['geodata_timer'] = asdict(update.nodes[node.id])
                        if update.returncode:
                            error = 'Geodata timer reconciliation failed'
        success = error is None
        if success:
            ready.add(node.id)
        record_result(store, node.id, desired, observed_release=desired if success else None, path_verified=success, error=error,
                      geodata={'bundle_id': observed.get('bundle_id'), 'updated_at': observed.get('geodata_updated_at'),
                               'hold': observed.get('geodata_hold', False)} if success else None)
        state = store.read()
        if success:
            state['nodes'][node.id]['node_release'] = releases[node.id].id
            store.save(state)
        outcome.update(success=success, error=error)
        report['nodes'][node.id] = outcome
        report['success'] &= success
    record_activation(store, network, desired, credentials=credentials)
    atomic_json(store.directory / report_name, report)
    return report
