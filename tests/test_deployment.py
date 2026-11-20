from dataclasses import replace
from pathlib import Path
import json
import shutil
import tempfile
import unittest
from unittest.mock import patch
import uuid

import test_bundles

from vpnctl.ansible import DeploymentError, NodeResult, RunResult
from vpnctl.deployment import apply
from vpnctl.network import Check, Failover, Publication, SSH
from vpnctl.profiles import export
from vpnctl.publication import publish
from vpnctl.rollback import rollback
from vpnctl.state import StateError, StateStore
from test_xray import xray_network


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = self.root / 'key.pub'
        self.key.write_text('ssh-ed25519 test-key')
        network = xray_network()
        nodes = tuple(replace(node, provider='ssh', ssh=SSH(node.addresses[0], 'admin', known_hosts_file='/pinned/hosts')) for node in network.nodes)
        checks = (Check('entry-1', 'russian', 'http://ru.test/whoami', {'node': 'russian'}),
                  Check('entry-1', 'foreign', 'http://foreign.test/whoami', {'node': 'foreign'}),
                  Check('exit-1', 'foreign', 'http://foreign.test/whoami', {'node': 'foreign'}))
        self.network = replace(network, nodes=nodes, checks=checks)
        self.store = StateStore(self.root / 'state', network.project_id)
        self.store.initialize()
        with self.store.lock():
            state = self.store.read()
            self.credential = str(uuid.uuid4())
            state['access'][self.credential] = {'entries': 'all', 'status': 'pending'}
            self.store.save(state)
        self.calls = []
        self.failure = None

    def runner(self, playbook, inventory, variables, directory):
        node = next(iter(inventory['all']['hosts']))
        self.calls.append((node, playbook.name))
        failed = (node, playbook.name) == self.failure
        result = NodeResult(status='failed' if failed else 'success', failures=int(failed))
        if playbook.name == 'apply.yml' and not failed:
            result.activation = {'success': True, 'changed': True, 'release_id': variables['vpnctl_release_id']}
        return RunResult('failed' if failed else 'successful', int(failed), {node: result})

    def deploy(self):
        with patch('vpnctl.xray.validate_config'):
            return apply(self.network, self.store, public_key=self.key, admin_cidrs=['192.0.2.0/24'], runner=self.runner)

    def test_partial_result_keeps_secrets_and_retries_saved_release(self):
        self.failure = ('entry-1', 'apply.yml')
        result = self.deploy()
        self.assertFalse(result['success'])
        state = self.store.read()
        self.assertIsNotNone(state['nodes']['exit-1']['applied_release'])
        self.assertIsNone(state['nodes']['entry-1']['applied_release'])
        secrets = state['service_secrets']
        access = state['access']
        saved = {path.name for path in (self.store.directory / 'releases').iterdir()}
        self.failure = None
        self.assertTrue(self.deploy()['success'])
        self.assertEqual(self.store.read()['service_secrets'], secrets)
        self.assertEqual(set(self.store.read()['access']), set(access))
        self.assertEqual(self.store.read()['access'][self.credential]['status'], 'active')
        self.assertEqual({path.name for path in (self.store.directory / 'releases').iterdir()}, saved)
        self.assertNotIn(self.credential, (self.store.directory / 'apply-result.json').read_text())

    def test_failed_exit_does_not_modify_dependent_entry(self):
        self.failure = ('exit-1', 'prepare.yml')
        report = self.deploy()
        self.assertFalse(report['success'])
        self.assertEqual(self.calls, [('exit-1', 'prepare.yml')])
        self.assertIn('required exit', report['nodes']['entry-1']['error'])

    def test_new_exit_path_failure_preserves_previously_applied_entry(self):
        self.assertTrue(self.deploy()['success'])
        previous = self.store.read()['nodes']['entry-1']['applied_release']
        self.calls.clear()
        exit_node = next(node for node in self.network.nodes if node.role == 'exit')
        service = next(connection for connection in self.network.connections if connection.kind == 'service')
        self.network = replace(self.network, nodes=self.network.nodes + (replace(exit_node, id='exit-2'),),
                               connections=self.network.connections + (replace(service, id='second-exit', node='exit-2'),),
                               checks=self.network.checks + (Check('exit-2', 'foreign', 'http://foreign.test/whoami', {'node': 'foreign'}),),
                               failover=Failover('http://203.0.113.1/whoami'))
        self.failure = ('exit-2', 'apply.yml')
        report = self.deploy()
        self.assertFalse(report['success'])
        self.assertTrue(report['nodes']['exit-1']['success'])
        self.assertEqual(self.calls, [('exit-1', 'prepare.yml'), ('exit-1', 'apply.yml'), ('exit-1', 'firewall.yml'),
                                     ('exit-1', 'geodata.yml'),
                                     ('exit-2', 'prepare.yml'), ('exit-2', 'apply.yml')])
        self.assertEqual(self.store.read()['nodes']['entry-1']['applied_release'], previous)
        self.assertEqual(self.store.read()['access'][self.credential]['status'], 'pending')

    def test_missing_checks_fail_before_state_or_nodes_change(self):
        original = self.store.path.read_bytes()
        self.network = replace(self.network, checks=())
        with self.assertRaisesRegex(DeploymentError, 'checks'):
            self.deploy()
        self.assertEqual(self.store.path.read_bytes(), original)
        self.assertFalse(self.calls)

    def test_new_entries_remain_unpublished_until_every_path_is_ready(self):
        self.network = replace(self.network, publication=Publication('entry-1', 'https://subscriptions.test/vpn', '/tls/cert', '/tls/key'))
        with patch('vpnctl.publication.deploy_publication') as publication, patch('vpnctl.xray.validate_config'):
            self.assertTrue(self.deploy()['success'])
            first = publish(self.network, self.store)
            url = Path(first['url_file']).read_bytes()
            previous = self.store.read()
            entry = next(node for node in self.network.nodes if node.role == 'entry')
            listener = next(link for link in self.network.connections if link.kind == 'client')
            self.network = replace(self.network,
                nodes=self.network.nodes + tuple(replace(entry, id=f'entry-{i}') for i in (2, 3)),
                connections=tuple(replace(link, sources=('entry-1', 'entry-2', 'entry-3')) if link.kind == 'service' else link
                                  for link in self.network.connections) + tuple(replace(listener, id=f'client-{i}', node=f'entry-{i}') for i in (2, 3)),
                checks=self.network.checks + tuple(replace(check, node=f'entry-{i}') for i in (2, 3)
                                                   for check in self.network.checks if check.node == 'entry-1'),
                failover=Failover('http://203.0.113.1/whoami'))
            self.failure = ('entry-3', 'apply.yml')
            self.assertFalse(self.deploy()['success'])
            for operation in (export, publish):
                with self.assertRaises(StateError):
                    operation(self.network, self.store)
            self.assertEqual(publication.call_count, 1)
            self.assertEqual(self.store.read()['publication'], previous['publication'])
            self.assertEqual(Path(first['url_file']).read_bytes(), url)
            self.failure = None
            self.assertTrue(self.deploy()['success'])
            second = publish(self.network, self.store)
        self.assertEqual(Path(second['url_file']).read_bytes(), url)
        state = self.store.read()
        self.assertEqual(set(state['access']), set(previous['access']))
        self.assertTrue(all(state['service_secrets'][key] == value for key, value in previous['service_secrets'].items()))
        config = json.loads((self.store.directory / 'profiles' / second['profile_id'] / 'config.json').read_bytes())
        entries = [outbound for outbound in config['outbounds'] if outbound['protocol'] == 'vless']
        self.assertEqual(len(entries), 3)
        self.assertTrue(all(item['settings']['vnext'][0]['users'][0]['id'] == self.credential for item in entries))

    def test_snapshot_records_observed_bundle_instead_of_requested_bundle(self):
        source = test_bundles.BundleTests()
        source.setUp()
        self.network = replace(self.network, geodata=source.sources)
        requested = source.prepare(self.store.directory / 'geodata', self.network)
        source.files['geoip'] += b'\x18\x00'
        entry_bundle = source.prepare(self.root / 'node-bundles', self.network)
        source.files['geoip'] += b'\x18\x00'
        exit_bundle = source.prepare(self.root / 'node-bundles', self.network)
        bundles = {'entry-1': entry_bundle, 'exit-1': exit_bundle}
        def runner(playbook, inventory, variables, directory):
            if playbook.name == 'rollback-preflight.yml':
                return RunResult('successful', 0, {node: NodeResult(status='success') for node in inventory['all']['hosts']})
            result = self.runner(playbook, inventory, variables, directory)
            if playbook.name == 'apply.yml':
                node = next(iter(result.nodes))
                active = bundles[node]
                if variables['vpnctl_release_operation'] == 'rollback':
                    self.assertEqual(variables['vpnctl_release_bundle']['id'], active.manifest['bundle_id'])
                result.nodes[node].activation.update(bundle_id=active.manifest['bundle_id'], geodata_hold=True,
                                                     geodata_updated_at='2026-11-19T00:00:00+00:00')
                shutil.copytree(active.path, Path(variables['vpnctl_release_observed_directory']) / active.manifest['bundle_id'])
            return result
        with patch('vpnctl.xray.validate_config'), patch('vpnctl.deployment.prepare_controller_bundle', return_value=requested):
            first = apply(self.network, self.store, public_key=self.key, admin_cidrs=['192.0.2.0/24'], runner=runner)
            self.assertTrue(first['success'])
            snapshot_path = self.store.directory / 'deployments' / (first['config_revision'] + '.json')
            snapshot = snapshot_path.read_bytes()
            second = apply(self.network, self.store, public_key=self.key, admin_cidrs=['192.0.2.0/24'], runner=runner)
            self.assertTrue(second['success'])
            self.assertEqual(snapshot_path.read_bytes(), snapshot)
            self.assertTrue(rollback(self.network, self.store, first['config_revision'], runner=runner)['success'])
        self.assertEqual(json.loads(snapshot)['bundles'], {node: bundle.manifest['bundle_id'] for node, bundle in bundles.items()})
        for node_id, node in self.store.read()['nodes'].items():
            self.assertEqual(node['active_geodata'], bundles[node_id].manifest['bundle_id'])
            self.assertTrue(node['geodata_hold'])


if __name__ == '__main__':
    unittest.main()
