import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.ansible import DeploymentError
from vpnctl.network import parse_network
from vpnctl.publication import publish, restore
from vpnctl.state import atomic_json


OBSERVE = '''import hashlib,json,pathlib,sys,time,urllib.request
url=json.loads(pathlib.Path(sys.argv[1]).read_text())['url']
stop,output=map(pathlib.Path,sys.argv[2:])
deadline=time.monotonic()+180
pairs=set();errors=total=0
while not stop.exists() and time.monotonic()<deadline:
 try:
  with urllib.request.urlopen(url,timeout=3) as response:
   body=response.read();header=response.headers.get('routing','')
   pairs.add((hashlib.sha256(body).hexdigest(),hashlib.sha256(header.encode()).hexdigest()));total+=1
 except Exception: errors+=1
 time.sleep(.02)
output.write_text(json.dumps({'pairs':sorted(pairs),'errors':errors,'requests':total}))
'''


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an applied static publication')
class PublicationRollbackTests(unittest.TestCase):
    def test_updates_and_rollback_serve_only_matching_body_header_pairs(self):
        lab = Lab()
        network = parse_network(without_nulls(json.loads((lab.store.directory / 'lab/applied-network.json').read_text())))
        self.assertIsNotNone(network.publication)
        before = lab.store.read()
        first = publish(network, lab.store, access_index=1, socks_port=10808)
        def pair(result):
            directory = lab.store.directory / 'profiles' / result['profile_id']
            headers = json.loads((directory / 'headers.json').read_text())
            return [hashlib.sha256((directory / 'config.json').read_bytes()).hexdigest(), hashlib.sha256(headers['routing'].encode()).hexdigest()]
        with tempfile.TemporaryDirectory(dir=lab.store.directory / 'lab') as temporary:
            stop, observed = Path(temporary) / 'stop', Path(temporary) / 'observed.json'
            process = subprocess.Popen([sys.executable, '-c', OBSERVE, first['url_file'], str(stop), str(observed)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                second = publish(network, lab.store, access_index=1, socks_port=10809)
                self.assertNotEqual(first['release_id'], second['release_id'])
                self.assertEqual(first['url_file'], second['url_file'])
                restored = restore(network, lab.store, first['release_id'])
                self.assertTrue(restored['success'])
            finally:
                stop.touch()
                process.wait(timeout=10)
            observation = json.loads(observed.read_text())
        self.assertGreater(observation['requests'], 1)
        self.assertEqual(observation['errors'], 0)
        self.assertEqual(sorted(observation['pairs']), sorted([pair(first), pair(second)]))
        with lab.store.lock():
            state = lab.store.read()
            original = state['nodes']['entry-1']['applied_release']
            state['nodes']['entry-1']['applied_release'] = 'unconfirmed'
            lab.store.save(state)
        try:
            with self.assertRaisesRegex(DeploymentError, 'matching entry releases'):
                restore(network, lab.store, second['release_id'])
        finally:
            with lab.store.lock():
                state = lab.store.read()
                state['nodes']['entry-1']['applied_release'] = original
                lab.store.save(state)
        self.assertEqual(lab.store.read()['publication']['release_id'], first['release_id'])
        self.assertEqual(set(lab.store.read()['access']), set(before['access']))
        self.assertEqual(lab.store.read()['service_secrets'], before['service_secrets'])
        atomic_json(lab.store.directory / 'lab/publication-rollback-check.json', {
            'requests_during_updates': observation['requests'], 'response_errors': observation['errors'],
            'observed_complete_pairs': len(observation['pairs']), 'mixed_pairs': 0,
            'stable_url': True, 'server_mismatch_rejected': True, 'credentials_preserved': True,
            'restored_publication': first['release_id'],
        })


if __name__ == '__main__':
    unittest.main()
