from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import unittest
from urllib.request import urlopen

from dns_helpers import DNSProbe
from geodata_helpers import cached_apply
from lab_helpers import Lab
from vpnctl.access import issue
from vpnctl.ansible import DeploymentError
from vpnctl.publication import publish
from vpnctl.rollback import rollback
from vpnctl.snapshots import saved_network
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an applied published lab network')
class RollbackTests(unittest.TestCase):
    def test_restore_server_paths_and_publication_without_deleting_new_access(self):
        lab = Lab()
        network = saved_network(json.loads((lab.store.directory / 'lab/applied-network.json').read_text()))
        baseline = cached_apply(network, lab)
        self.assertTrue(baseline['success'], baseline)
        publication = publish(network, lab.store, access_index=1)
        url = json.loads(Path(publication['url_file']).read_text())['url']
        with urlopen(url, timeout=10) as response:
            old_body, old_routing = response.read(), response.headers['routing']
        old_releases = {node.id: lab.store.read()['nodes'][node.id]['node_release'] for node in network.nodes}
        newer = issue(lab.store, network)
        candidate = replace(network, connections=tuple(replace(link, port=link.port + 1) if link.kind == 'client' else link for link in network.connections))
        changed = cached_apply(candidate, lab)
        self.assertTrue(changed['success'], changed)
        publish(candidate, lab.store, access_index=1)
        with urlopen(url, timeout=10) as response:
            self.assertNotEqual(response.read(), old_body)
        before = lab.store.read()
        missing = replace(candidate, nodes=tuple(node for node in candidate.nodes if node.role != 'exit'))
        with self.assertRaises(DeploymentError):
            rollback(missing, lab.store, baseline['config_revision'])
        self.assertEqual(lab.store.read(), before)
        result = rollback(candidate, lab.store, baseline['config_revision'])
        self.assertTrue(result['success'], result)
        state = lab.store.read()
        self.assertEqual(state['access'][newer]['status'], 'pending')
        self.assertEqual(set(state['access']), set(before['access']))
        self.assertEqual(state['service_secrets'], before['service_secrets'])
        self.assertEqual({node.id: state['nodes'][node.id]['node_release'] for node in network.nodes}, old_releases)
        with urlopen(url, timeout=10) as response:
            self.assertEqual(response.read(), old_body)
            self.assertEqual(response.headers['routing'], old_routing)
        probe = DNSProbe(network.policy, network.dns, lab=lab)
        config = json.loads(old_body)
        # The saved profile uses downloaded assets; the path probe only needs its authenticated entry connection.
        outbound = next(item for item in config['outbounds'] if item['protocol'] == 'vless')
        probe_config = {'inbounds': [{'listen': '127.0.0.1', 'port': probe.client_port, 'protocol': 'socks'}], 'outbounds': [outbound]}
        try:
            probe.start_client(config=probe_config)
            foreign = lab.state['resources']['exit-1']['addresses']['mesh']
            response = probe.request(foreign)
            self.assertEqual(response['rc'], 0)
            self.assertEqual(json.loads(response['body'])['peer'], foreign)
        finally:
            probe.close()
        atomic_json(lab.store.directory / 'lab/applied-network.json', network.canonical())
        atomic_json(lab.store.directory / 'lab/rollback-check.json', {
            'restored_config_revision': baseline['config_revision'], 'node_releases': old_releases,
            'restored_profile_sha256': hashlib.sha256(old_body).hexdigest(), 'previous_path_verified': True,
            'publication_restored': True, 'missing_dependency_rejected': True, 'registry_preserved': True,
            'newer_access_pending': True,
        })


if __name__ == '__main__':
    unittest.main()
