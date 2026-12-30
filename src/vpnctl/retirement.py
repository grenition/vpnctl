from vpnctl.resources import PLAYBOOKS
from dataclasses import replace
from pathlib import Path

from vpnctl.ansible import DeploymentError, inventory, run_playbook
from vpnctl.network import SSH


def stop_managed(network, store, node, *, runner=run_playbook):
    state = store.read()
    parameters = {}
    if node.provider == 'lima':
        parameters[node.id] = SSH(**state['resources'][node.id]['ssh'])
    targets = inventory(network, parameters, only=node.id, users={key: item.get('admin_user') for key, item in state['nodes'].items()})
    host = targets['all']['hosts'][node.id]
    host['ansible_user'] = state['nodes'].get(node.id, {}).get('admin_user', host['ansible_user'])
    playbook = PLAYBOOKS / 'stop-managed.yml'
    result = runner(playbook, targets, {}, store.directory)
    if result.returncode or result.nodes[node.id].status != 'success':
        raise DeploymentError(f'Node {node.id}: stopping managed services failed')


def check_omitted_nodes(network, state):
    configured = {node.id for node in network.nodes}
    omitted = {key: record for key, record in state['nodes'].items()
               if key not in configured and record.get('desired_state') != 'absent'}
    deployed = sorted(key for key, record in omitted.items() if record.get('applied_release'))
    if deployed:
        raise DeploymentError(
            'Complete retirement before omitting nodes: ' + ', '.join(deployed) + '. '
            'If deployment was incomplete, retry vpnctl apply with the nodes active before draining them.'
        )
    return omitted


def begin_transitions(network, store, grace_seconds):
    from time import time
    from vpnctl.snapshots import load_snapshot

    if not isinstance(grace_seconds, int) or grace_seconds < 0:
        raise DeploymentError('Grace period must be a nonnegative number of seconds')
    state = store.read()
    check_omitted_nodes(network, state)
    changed = False
    for node in network.nodes:
        record = state['nodes'].get(node.id, {})
        transition = record.get('retirement')
        if node.desired_state == 'active':
            if transition:
                del record['retirement']
                changed = True
            continue
        if record.get('desired_state') == 'absent':
            if node.desired_state != 'absent':
                raise DeploymentError(f'Node {node.id}: reactivate a retired node before draining it again')
            continue
        if not record.get('applied_release'):
            raise DeploymentError(f'Node {node.id}: no verified deployment to retire')
        if not transition:
            if node.desired_state != 'draining':
                raise DeploymentError(f'Node {node.id}: apply draining before requesting removal')
            transition = {'previous': record['applied_release'], 'deadline': time() + grace_seconds}
            record['retirement'] = transition
            record['desired_state'] = 'draining'
            changed = True
        previous, _ = load_snapshot(store, transition['previous'])
        original = next((item for item in previous.nodes if item.id == node.id), None)
        if not original or replace(node, desired_state='active') != original:
            raise DeploymentError(f'Node {node.id}: retirement requires the original resource identity')
    if changed:
        store.save(state)


def grace_listeners(store, state, requested, inventory):
    from ipaddress import ip_network
    from vpnctl.snapshots import load_snapshot

    for node in requested.nodes:
        record = state['nodes'].get(node.id, {})
        if node.desired_state == 'active' or node.role != 'entry' or record.get('desired_state') != 'draining':
            continue
        previous, _ = load_snapshot(store, record['retirement']['previous'])
        # Preserve the old entry's service ingress while its cached profile can still connect.
        addresses = node.addresses or (state['resources'][node.id]['addresses']['mesh'],)
        for link in previous.connections:
            hosts = inventory['all']['hosts']
            if node.id in link.sources and link.node in hosts:
                listeners = hosts[link.node]['vpnctl_base_listeners']
                for address in addresses:
                    rule = {'port': str(link.port), 'proto': 'tcp', 'source': str(ip_network(address))}
                    if rule not in listeners:
                        listeners.append(rule)


def finish_transitions(network, store, report, runner):
    from time import time
    from vpnctl.lima import Lima
    from vpnctl.snapshots import load_snapshot

    state = store.read()
    failed = sorted(node for node, item in report['nodes'].items() if not item['success'])
    desired = report['config_revision']
    for node in sorted(network.nodes, key=lambda item: item.role != 'entry'):
        if node.desired_state == 'active':
            continue
        record = state['nodes'][node.id]
        if record.get('desired_state') == 'absent':
            report['nodes'][node.id] = {'success': True, 'state': 'absent', 'error': None}
            continue
        transition = record['retirement']
        error = None
        if failed:
            error = 'Missing dependency confirmation: ' + ', '.join(failed)
        elif node.desired_state == 'absent':
            if time() < transition['deadline']:
                error = 'Retirement grace period has not elapsed'
            elif state.get('publication') and state['publication']['config_revision'] != desired:
                error = 'Publish the updated client profile before retiring nodes'
            else:
                previous, _ = load_snapshot(store, transition['previous'])
                dependents = {source for link in previous.connections if link.node == node.id for source in link.sources}
                pending = sorted(dep for dep in dependents if state['nodes'].get(dep, {}).get('desired_state') == 'draining')
                if pending:
                    error = 'Draining entries still depend on this exit: ' + ', '.join(pending)
                else:
                    try:
                        if node.provider == 'lima':
                            Lima(store).remove(node.id, state['resources'][node.id])
                            state['resources'][node.id]['status'] = 'removed'
                        else:
                            stop_managed(network, store, node, runner=runner)
                    except DeploymentError as exc:
                        error = str(exc)
                    if not error:
                        record.update(desired_state='absent', observed_release=None)
                        store.save(state)
        report['nodes'][node.id] = {'success': not error, 'error': error, 'state': record['desired_state'],
                                    'grace_deadline': transition['deadline']}
        report['success'] &= not error
