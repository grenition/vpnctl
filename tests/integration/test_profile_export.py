import base64
import json
import os
from pathlib import Path
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.deployment import apply
from vpnctl.network import parse_network
from vpnctl.profiles import export
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires prepared lab nodes')
class ProfileExportTests(unittest.TestCase):
    def test_applied_access_exports_a_working_complete_profile(self):
        lab = Lab()
        network = parse_network(without_nulls(json.loads((lab.store.directory / 'lab/applied-network.json').read_text())))
        result = apply(network, lab.store)
        self.assertTrue(result['success'], result)
        full = export(network, lab.store, access_index=1, socks_port=10818)
        repeated = export(network, lab.store, access_index=1, socks_port=10818)
        self.assertEqual(repeated, full)
        directory = Path(full['directory'])
        config = json.loads((directory / 'config.json').read_bytes())
        headers = json.loads((directory / 'headers.json').read_bytes())
        routing = json.loads(base64.b64decode(headers['routing'].removeprefix('happ://routing/onadd/')))
        self.assertEqual(headers['dns-from-json-enable'], 'false')
        self.assertEqual(routing['RemoteDNSType'], 'DoU')
        diagnostic = export(network, lab.store, access_index=1, format='vless-uri', connection_id='lab-entry')
        self.assertFalse(diagnostic['full_policy'])
        probe = DNSProbe(network.policy, network.dns, lab=lab)
        foreign = lab.state['resources']['exit-1']['addresses']['mesh']
        try:
            probe.start_client(config=config)
            response = probe.request(foreign)
            self.assertEqual(response['rc'], 0)
            self.assertEqual(json.loads(response['body'])['peer'], foreign)
        finally:
            probe.close()
        atomic_json(lab.store.directory / 'lab/profile-export-check.json', {
            'profile_id': full['profile_id'], 'body_is_json': True, 'metadata_separate': True,
            'repeat_preserves_profile': True, 'server_credential_accepted': True, 'foreign_path_verified': True,
            'diagnostic_uri_separate': True, 'happ_verified': False,
        })


if __name__ == '__main__':
    unittest.main()
