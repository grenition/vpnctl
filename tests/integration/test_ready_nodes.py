from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.request import urlopen

from geodata_helpers import cached_apply
from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.ansible import run_playbook
from vpnctl.deployment import apply, prepare_inventory
from vpnctl.network import Check, Failover, Policy, TestDestination, parse_network
from vpnctl.profiles import export
from vpnctl.publication import publish, restore
from vpnctl.revisions import revision
from vpnctl.state import StateError, StateStore, atomic_json


def restore_lab(original, base, saved, subscription_files, lab):
    try:
        restored = cached_apply(original, base)
        if not restored['success']:
            raise AssertionError('Original lab deployment did not recover')
        if revision(original, base.store.read()) == saved['publication']['config_revision']:
            result = restore(original, base.store, saved['publication']['release_id'])
        else:
            result = publish(original, base.store, access_index=1)
        if not result['success']:
            raise AssertionError('Original lab publication did not recover')
    finally:
        for path, content in subscription_files.items():
            atomic_json(path, content)
        for node in ('entry-2', 'entry-3', 'exit-2'):
            lab.remote(node, 'sudo', 'systemctl', 'stop', 'vpnctl-xray', 'vpnctl-geodata.timer', 'vpnctl-geodata.service', check=False)


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires three entry VMs and two exit VMs')
class ReadyNodeTests(unittest.TestCase):
    def test_growth_publishes_only_after_all_new_paths_pass(self):
        base = Lab()
        original = parse_network(without_nulls(json.loads((base.store.directory / 'lab/applied-network.json').read_text())))
        saved = base.store.read()
        subscription_files = {path: json.loads(path.read_text()) for path in (base.store.directory / 'subscriptions').glob('*.json')}
        entry = next(node for node in original.nodes if node.role == 'entry')
        exit_node = next(node for node in original.nodes if node.role == 'exit')
        nodes = original.nodes + (replace(entry, id='entry-2'), replace(entry, id='entry-3'), replace(exit_node, id='exit-2'))
        lab = Lab(replace(original, nodes=nodes))
        addresses = {node.id: saved['resources'][node.id]['addresses']['mesh'] for node in nodes}
        foreign = addresses['exit-1']
        client = next(link for link in original.connections if link.kind == 'client')
        service = next(link for link in original.connections if link.kind == 'service')
        target = {'target': '127.0.0.1:18443', 'server_name': 'target.test'}
        temporary = tempfile.TemporaryDirectory(prefix='scaling-', dir=base.store.directory / 'lab')
        self.addCleanup(temporary.cleanup)
        store = StateStore(Path(temporary.name), original.project_id)
        store.initialize()
        with store.lock():
            store.save(deepcopy(saved))
        engine = base.store.directory / 'tools/xray'

        def topology(entry_count, exit_count):
            active = tuple(node for node in nodes if int(node.id.rsplit('-', 1)[1]) <= (entry_count if node.role == 'entry' else exit_count))
            entries = tuple(node.id for node in active if node.role == 'entry')
            connections = tuple(replace(client, id=client.id if node.id == entry.id else 'scale-' + node.id,
                                        node=node.id, options=target) if node.role == 'entry' else
                                replace(service, id=service.id if node.id == exit_node.id else 'scale-' + node.id,
                                        node=node.id, sources=entries, options=target) for node in active)
            policy = Policy(test_destinations=tuple(TestDestination(addresses[node], 18080, 'russian') for node in entries)
                            + (TestDestination(foreign, 18080, 'foreign'),))
            checks = tuple(Check(node.id, 'foreign', f'http://{foreign}:18080/whoami', {'node': 'exit-1'}) for node in active)
            checks += tuple(Check(node, 'russian', f'http://{addresses[node]}:18080/whoami', {'node': node}) for node in entries)
            return replace(original, nodes=active, connections=connections, policy=policy, geodata=None, checks=checks,
                           failover=Failover(f'http://{foreign}:18080/whoami', timeout_seconds=10, recovery_seconds=60))

        def deploy(network):
            result = apply(network, store, engine=engine)
            self.assertTrue(result['success'], result)
            return result

        def publication(network):
            result = publish(network, store, access_index=1, engine=engine)
            url = json.loads(Path(result['url_file']).read_text())['url']
            with urlopen(url, timeout=10) as response:
                return result, url, response.read()

        def reject(network, failed_node, previous_url, previous_body):
            broken = replace(network, checks=tuple(replace(check, expect={'node': 'unready-node'})
                             if check.node == failed_node and check.route == 'foreign' else check for check in network.checks))
            result = apply(broken, store, engine=engine)
            self.assertFalse(result['success'])
            self.assertFalse(result['nodes'][failed_node]['success'])
            for operation in (export, publish):
                with self.assertRaises(StateError):
                    operation(broken, store, access_index=1, engine=engine)
            with urlopen(previous_url, timeout=10) as response:
                self.assertTrue(response.read() == previous_body, 'Publication changed after failed readiness')
            return result

        expanded = topology(3, 2)
        inventory = prepare_inventory(expanded, store.read())
        third = {'all': {'hosts': {'entry-3': inventory['all']['hosts']['entry-3']}}}
        prepared = run_playbook(lab.root / 'ansible/fixtures.yml', third,
            {'vpnctl_lab_enabled': True, 'vpnctl_lab_tls_certificate': str(base.store.directory / 'lab/target.crt'),
             'vpnctl_lab_tls_key': str(base.store.directory / 'lab/target.key'),
             'vpnctl_base_xray_local_archives': {'aarch64': str(base.store.directory / 'tools/xray-26.11.9-linux-arm64.zip')}},
            store.directory, timeout=600)
        self.assertEqual(prepared.returncode, 0, prepared)
        with ExitStack() as stack:
            stack.enter_context(lab.permit_tcp('exit-1', (18080,), (addresses['exit-2'],)))
            try:
                deploy(topology(1, 1))
                _, url, body = publication(topology(1, 1))
                baseline = store.read()
                rejected_entry = reject(topology(3, 1), 'entry-3', url, body)
                deploy(topology(3, 1))
                _, next_url, body = publication(topology(3, 1))
                self.assertTrue(next_url == url, 'Subscription URL changed')
                before = {node: store.read()['nodes'][node]['node_release'] for node in ('entry-1', 'entry-2', 'entry-3')}
                rejected_exit = reject(expanded, 'exit-2', url, body)
                self.assertTrue(all(store.read()['nodes'][node]['node_release'] == release for node, release in before.items()))
                deploy(expanded)
                published, next_url, body = publication(expanded)
                self.assertTrue(next_url == url, 'Subscription URL changed')
                after = store.read()
                self.assertTrue(set(after['access']) == set(baseline['access']), 'Issued credentials changed')
                self.assertTrue(all(after['service_secrets'][key] == value for key, value in baseline['service_secrets'].items()))
                self.assertEqual(after['resources'], baseline['resources'])
                outbounds = [item for item in json.loads(body)['outbounds'] if item['protocol'] == 'vless']
                self.assertEqual(len(outbounds), 3)
                self.assertTrue(all(item['settings']['vnext'][0]['users'][0]['id'] in baseline['access'] for item in outbounds))
                atomic_json(base.store.directory / 'lab/ready-nodes-check.json', {
                    'entries': [1, 3], 'exits': [1, 2], 'failed_entry_unpublished': True,
                    'failed_exit_preserved_entries': True, 'old_publication_preserved_on_failure': True,
                    'uuid_preserved': True, 'resource_ids_preserved': True, 'subscription_url_preserved': True,
                    'final_publication_id': published['release_id'], 'entry_failure': rejected_entry,
                    'exit_failure': rejected_exit, 'all_role_paths_verified': True,
                })
            finally:
                restore_lab(original, base, saved, subscription_files, lab)


if __name__ == '__main__':
    unittest.main()
