from dataclasses import asdict
from datetime import datetime, timezone
from ipaddress import ip_address, ip_interface, ip_network
import json
from pathlib import Path
import socket
from urllib.parse import urlsplit

from vpnctl.ansible import DeploymentError, NodeResult, RunResult, inventory, run_playbook
from vpnctl.access import record_activation
from vpnctl.builtin_adapters import registry
from vpnctl.bundles import digest, prepare_bundle
from vpnctl.network import SSH
from vpnctl.node_package import build_package
from vpnctl.releases import save_release
from vpnctl.revisions import record_result, revision, stage_desired
from vpnctl.snapshots import save_snapshot
from vpnctl.state import atomic_json


def prepare_inventory(network, state, *, public_key=None, admin_cidrs=(), administration=None):
    try:
        parameters = {node.id: SSH(**state['resources'][node.id]['ssh']) for node in network.nodes if node.provider == 'lima'}
    except (KeyError, TypeError):
        raise DeploymentError('Lima resources are missing; run lab up before apply') from None
    generated = inventory(network, parameters)
    for node in network.nodes:
        ssh = parameters.get(node.id) or node.ssh
        host = generated['all']['hosts'][node.id]
        host['ansible_user'] = state['nodes'].get(node.id, {}).get('admin_user', ssh.user)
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


def apply(network, store, *, public_key=None, admin_cidrs=(), playbooks=None, engine=None, runner=run_playbook):
    if network.project_id != store.project_id:
        raise DeploymentError('State belongs to a different project')
    registry.validate(network, export_format=None)
    if not network.nodes or any(node.desired_state != 'active' for node in network.nodes):
        raise DeploymentError('Apply requires active nodes; retirement is a separate operation')
    selected = {}
    for node in network.nodes:
        connections = sorted((connection for connection in network.connections if connection.node == node.id), key=lambda item: item.id)
        if not connections or len({connection.adapter for connection in connections}) != 1:
            raise DeploymentError(f'Node {node.id}: one server adapter with at least one listener is required')
        selected[node.id] = connections[0]
        required = {'foreign'} if node.role == 'exit' else {'russian'} | ({'foreign'} if any(node.id in connection.sources for connection in network.connections) else set())
        if required - {check.route for check in network.checks if check.node == node.id}:
            raise DeploymentError(f'Node {node.id}: checks must cover every required traffic path')
    playbooks = playbooks or Path(__file__).resolve().parents[2] / 'ansible'
    with store.lock():
        state = store.read()
        desired = revision(network, state)
        generated = prepare_inventory(network, state, public_key=public_key, admin_cidrs=admin_cidrs)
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
            bundle = prepare_bundle(network, store.directory / 'geodata', validate_all)
        else:
            validate_all(None)
        releases = {}
        for node_id, (config, check, version) in configs.items():
            health = [{'url': item.url, 'expect': item.expect} for item in network.checks if item.node == node_id]
            releases[node_id] = save_release(store.directory / 'releases', config, check, engine_version=version,
                                            config_revision=desired, policy_revision=digest(asdict(network.policy)),
                                            health=health, geodata_required=network.geodata is not None,
                                            updates=network.canonical() if network.geodata else None)
        save_snapshot(store, network, state, desired, releases, bundle, generated)
        report = activate_releases(network, store, desired, generated, releases, bundle, playbooks, runner)
        if report['success']:
            state = store.read()
            state['deployments'][desired]['verified'] = True
            state['active_deployment'] = desired
            store.save(state)
        return report


def activate_releases(network, store, desired, generated, releases, bundle, playbooks, runner, *,
                      prepare=True, credentials=None, report_name='apply-result.json'):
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
                variables = {'vpnctl_release_source': str(releases[node.id].path), 'vpnctl_release_id': releases[node.id].id,
                             'vpnctl_release_updates': bool(releases[node.id].manifest.get('geodata_updates'))}
                if bundle:
                    variables['vpnctl_release_bundle'] = {'id': bundle.manifest['bundle_id'], 'path': str(bundle.path)}
                activation = invoke('apply.yml', one, variables)
                outcome['activate'] = asdict(activation.nodes[node.id])
                observed = activation.nodes[node.id].activation or {}
                if activation.returncode or not observed.get('success') or observed.get('release_id') != releases[node.id].id:
                    error = 'Node activation or path verification failed'
                else:
                    firewall = invoke('firewall.yml', one, {})
                    outcome['firewall'] = asdict(firewall.nodes[node.id])
                    if firewall.returncode:
                        error = 'Firewall reconciliation failed after activation'
                    else:
                        timer = {'vpnctl_geodata_enabled': bool(releases[node.id].manifest.get('geodata_updates'))}
                        if timer['vpnctl_geodata_enabled']:
                            timer.update(vpnctl_geodata_package_id=package[0], vpnctl_geodata_package_source=str(package[1]),
                                         vpnctl_geodata_interval=network.geodata.update_interval_seconds,
                                         vpnctl_geodata_jitter=network.geodata.update_jitter_seconds)
                        update = invoke('geodata.yml', one, timer)
                        outcome['geodata_timer'] = asdict(update.nodes[node.id])
                        if update.returncode:
                            error = 'Geodata timer reconciliation failed'
        success = error is None
        if success:
            ready.add(node.id)
        record_result(store, node.id, desired, observed_release=desired if success else None, path_verified=success, error=error,
                      geodata={'bundle_id': bundle.manifest['bundle_id'], 'updated_at': datetime.now(timezone.utc).isoformat(), 'hold': False}
                      if success and bundle else None)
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
