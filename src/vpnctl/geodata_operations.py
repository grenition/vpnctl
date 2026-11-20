from vpnctl.resources import PLAYBOOKS
from pathlib import Path

from vpnctl.ansible import DeploymentError, inventory, run_playbook
from vpnctl.network import SSH
from vpnctl.state import StateError, atomic_json


def resume(network, store, *, nodes=None, runner=run_playbook):
    if network.project_id != store.project_id:
        raise StateError('State belongs to a different project')
    selected = set(nodes) if nodes else {node.id for node in network.nodes if node.desired_state == 'active'}
    if not selected or selected - {node.id for node in network.nodes if node.desired_state == 'active'}:
        raise StateError('Resume requires configured active nodes')
    with store.lock():
        state = store.read()
        if any(not state['nodes'].get(node, {}).get('node_release') for node in selected):
            raise StateError('Resume requires previously applied node releases')
        try:
            parameters = {node.id: SSH(**state['resources'][node.id]['ssh']) for node in network.nodes if node.provider == 'lima'}
        except (KeyError, TypeError):
            raise StateError('Resume requires saved SSH connectivity') from None
        generated = inventory(network, parameters, users={key: item.get('admin_user') for key, item in state['nodes'].items()})
        hosts = generated['all']['hosts']
        generated['all']['hosts'] = {node: hosts[node] | {
            'ansible_user': state['nodes'][node].get('admin_user', hosts[node]['ansible_user']),
            'vpnctl_geodata_expected_release': state['nodes'][node]['node_release'],
        } for node in selected}
        generated['all'].pop('children', None)
        report = {'success': True, 'nodes': {}}
        try:
            result = runner(PLAYBOOKS / 'geodata-resume.yml', generated, {}, store.directory)
        except DeploymentError:
            result = None
        for node in sorted(selected):
            observed = (result.nodes[node].activation or {}) if result else {}
            success = bool(result and result.nodes[node].status == 'success' and observed.get('success')
                           and observed.get('geodata_hold') is False and observed.get('release_id') == state['nodes'][node]['node_release'])
            if success:
                state['nodes'][node].update(geodata_hold=False, active_geodata=observed.get('bundle_id'),
                                            geodata_updated_at=observed.get('geodata_updated_at'))
            report['nodes'][node] = {'success': success, 'changed': observed.get('changed', False) if success else False,
                                     'error': None if success else 'Geodata resume remains unconfirmed'}
            report['success'] &= success
        store.save(state)
        atomic_json(store.directory / 'geodata-resume-result.json', report)
        return report
