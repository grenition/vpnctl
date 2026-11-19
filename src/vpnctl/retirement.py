from dataclasses import replace
from pathlib import Path

from vpnctl.ansible import DeploymentError, inventory, run_playbook
from vpnctl.network import SSH


def stop_managed(network, store, node, *, runner=run_playbook):
    state = store.read()
    parameters = {}
    if node.provider == 'lima':
        parameters[node.id] = SSH(**state['resources'][node.id]['ssh'])
    targets = inventory(replace(network, nodes=(replace(node, desired_state='draining'),)), parameters)
    host = targets['all']['hosts'][node.id]
    host['ansible_user'] = state['nodes'].get(node.id, {}).get('admin_user', host['ansible_user'])
    playbook = Path(__file__).resolve().parents[2] / 'ansible/stop-managed.yml'
    result = runner(playbook, targets, {}, store.directory)
    if result.returncode or result.nodes[node.id].status != 'success':
        raise DeploymentError(f'Node {node.id}: stopping managed services failed')
