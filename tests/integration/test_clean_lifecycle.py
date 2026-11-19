"""Verify a completed clean lab against its saved releases and published profiles."""
import hashlib
import json
import os
from pathlib import Path
import unittest
from urllib.request import urlopen

from vpnctl.check import check
from vpnctl.network import load_network
from vpnctl.publication import verify_response
from vpnctl.snapshots import load_snapshot
from vpnctl.state import StateStore, atomic_json, read_private_json


@unittest.skipUnless(os.environ.get('VPNCTL_CLEAN_RUN'), 'Requires the isolated lifecycle acceptance state')
class CleanLifecycleTests(unittest.TestCase):
    def test_release_registry_and_subscription_after_rollback(self):
        root = Path(os.environ['VPNCTL_CLEAN_RUN']).resolve()
        network = load_network(root / 'network.toml')
        store = StateStore(root / 'state', network.project_id)
        state = store.read()
        first = read_private_json(store.directory / 'lab/deployment-2.json')
        growth = read_private_json(store.directory / 'lab/deployment-5.json')
        baseline, initial = load_snapshot(store, first['revision'])
        restored = state['active_deployment']
        target, snapshot = load_snapshot(store, restored)
        rollback = read_private_json(store.directory / 'rollback-result.json')
        self.assertTrue(rollback['success'] and rollback['publication']['success'])
        self.assertEqual(rollback['config_revision'], restored)
        self.assertEqual(target.canonical(), network.canonical())
        expanded, added = load_snapshot(store, growth['revision'])
        self.assertEqual(len(baseline.nodes), 2)
        self.assertEqual(len(target.nodes), 3)
        self.assertEqual(len(expanded.nodes), 5)
        self.assertTrue(set(initial['access']) == set(snapshot['access']) == set(added['access']) == set(state['access']), 'Issued access changed')
        publication_id = state['deployments'][restored]['publication_id']
        self.assertEqual(state['publication']['release_id'], publication_id)
        observed = check(target, store)
        self.assertTrue(observed['success'], observed)
        for node, result in observed['nodes'].items():
            self.assertEqual(result['config_revision'], restored)
            self.assertEqual(state['nodes'][node]['node_release'], snapshot['releases'][node])
        publications = store.directory / 'publications'
        original = read_private_json(publications / publication_id / 'manifest.json')['descriptor']
        enlarged = read_private_json(publications / growth['publication'] / 'manifest.json')['descriptor']
        self.assertTrue(original['hosting'] == enlarged['hosting'], 'Subscription host changed')
        self.assertTrue(set(original['profiles']) == set(enlarged['profiles']), 'Subscription path changed')
        for key, profile in original['profiles'].items():
            url = original['hosting']['base_url'] + '/' + key + '.json'
            verify_response(url, profile)
            with urlopen(url, timeout=5) as response:
                contents = response.read()
            self.assertEqual(hashlib.sha256(contents).hexdigest(), profile['sha256'])
            config = json.loads(contents)
            active = [link for link in config['outbounds'] if link['protocol'] == 'vless']
            self.assertEqual(len(active), 2)
            self.assertTrue(all(link['settings']['vnext'][0]['users'][0]['id'] in state['access'] for link in active), 'Unknown client')
        retired = [node for node, record in state['nodes'].items() if record['desired_state'] == 'absent']
        self.assertEqual(sorted(retired), ['entry-3', 'exit-2'])
        report = {'clean_initial_nodes': len(baseline.nodes), 'expanded_nodes': len(expanded.nodes),
                  'retired_nodes': retired, 'remaining_nodes': len(expanded.nodes) - len(retired),
                  'initial_revision': first['revision'], 'expanded_revision': growth['revision'],
                  'restored_revision': state['active_deployment'], 'matching_client_and_server_snapshots': True,
                  'access_preserved': True, 'publication_restored': True, 'restored_paths': observed}
        atomic_json(store.directory / 'lab/clean-lifecycle-check.json', report)
