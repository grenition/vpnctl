from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import unittest
from urllib.error import HTTPError
from urllib.request import urlopen

from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.deployment import apply
from vpnctl.network import Publication, parse_network
from vpnctl.publication import publish
from vpnctl.state import atomic_json


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires prepared lab nodes')
class PublicationTests(unittest.TestCase):
    def test_static_json_and_headers_share_a_stable_private_url(self):
        lab = Lab()
        network = parse_network(without_nulls(json.loads((lab.store.directory / 'lab/applied-network.json').read_text())))
        base_url = f'http://{lab.ssh["entry-1"].host}:18444/subscriptions'
        network = replace(network, publication=Publication('entry-1', base_url))
        result = apply(network, lab.store)
        self.assertTrue(result['success'], result)
        first = publish(network, lab.store, access_index=1)
        url = json.loads(Path(first['url_file']).read_text())['url']
        with urlopen(url, timeout=10) as response:
            body = response.read()
            headers = dict(response.headers.items())
        self.assertIsInstance(json.loads(body), dict)
        self.assertTrue(headers['routing'].startswith('happ://routing/onadd/'))
        for path in ('/', '/subscriptions/', '/manifest.json', '/nginx.conf'):
            with self.subTest(path=path), self.assertRaises(HTTPError) as error:
                urlopen(base_url.split('/subscriptions')[0] + path, timeout=5)
            self.assertEqual(error.exception.code, 404)
        pid = lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-publication', '--property=MainPID', '--value')
        repeated = publish(network, lab.store, access_index=1)
        self.assertEqual(first, repeated)
        self.assertEqual(lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-publication', '--property=MainPID', '--value'), pid)
        logs = lab.remote('entry-1', 'sudo', 'journalctl', '-u', 'vpnctl-publication', '--no-pager', '-o', 'cat')
        self.assertNotIn(url, logs)
        for credential in lab.store.read()['access']:
            self.assertNotIn(credential, logs)
        atomic_json(lab.store.directory / 'lab/applied-network.json', network.canonical())
        atomic_json(lab.store.directory / 'lab/publication-check.json', {
            'publication_id': first['release_id'], 'body_sha256': hashlib.sha256(body).hexdigest(),
            'routing_header_present': True, 'listing_denied': True, 'url_stable': True,
            'unchanged_master_pid': True, 'secret_in_service_log': False, 'happ_verified': False,
        })


if __name__ == '__main__':
    unittest.main()
