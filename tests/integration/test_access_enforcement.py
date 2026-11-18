import json
import os
import socket
import subprocess
import time
import unittest
import uuid

from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.access import issue
from vpnctl.deployment import apply
from vpnctl.network import parse_network
from vpnctl.state import atomic_json
from vpnctl.xray import XrayAdapter


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an applied lab network')
class AccessEnforcementTests(unittest.TestCase):
    def test_issued_uuid_passes_and_unknown_uuid_fails_on_the_server(self):
        lab = Lab()
        network = parse_network(without_nulls(json.loads((lab.store.directory / 'lab/applied-network.json').read_text())))
        credential = issue(lab.store, network)
        self.assertEqual(lab.store.read()['access'][credential]['status'], 'pending')
        report = apply(network, lab.store)
        self.assertTrue(report['success'], report)
        state = lab.store.read()
        self.assertEqual(state['access'][credential]['status'], 'active')
        self.assertEqual(state['access'][credential]['activated_entries'], ['entry-1'])
        entry = next(connection for connection in network.connections if connection.kind == 'client')
        exit_link = next(connection for connection in network.connections if connection.kind == 'service')
        target = state['resources']['exit-1']['addresses']['mesh']
        executable = lab.store.directory / 'tools/xray'
        path = lab.store.directory / 'lab/access-probe.json'
        def request(selected):
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            config = XrayAdapter().client_config(network, entry, state, credential, socks_port=port)
            outbound = next(item for item in config['outbounds'] if item['tag'] == entry.id)
            outbound['settings']['vnext'][0]['users'][0]['id'] = selected
            atomic_json(path, config)
            process = subprocess.Popen([str(executable), 'run', '-config', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 10
                while True:
                    try:
                        socket.create_connection(('127.0.0.1', port), .2).close()
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic() > deadline:
                            self.fail('Access probe did not start')
                        time.sleep(.1)
                return subprocess.run(['curl', '--silent', '--fail', '--max-time', '8', '--noproxy', '',
                                       '--proxy', f'socks5h://127.0.0.1:{port}', f'http://{target}:18080/whoami'],
                                      capture_output=True, text=True, timeout=12)
            finally:
                process.terminate()
                process.wait(timeout=10)
                path.unlink(missing_ok=True)
        valid = request(credential)
        self.assertEqual(valid.returncode, 0)
        self.assertEqual(json.loads(valid.stdout), {'node': 'exit-1', 'peer': target})
        self.assertNotEqual(request(str(uuid.uuid4())).returncode, 0)
        self.assertNotEqual(request(state['service_secrets'][exit_link.id]['uuid']).returncode, 0)
        atomic_json(lab.store.directory / 'lab/access-enforcement-check.json', {
            'issued_uuid_verified': True, 'unknown_uuid_rejected': True, 'service_uuid_rejected_at_entry': True,
            'credential_active_on_all_scoped_entries': True,
        })


if __name__ == '__main__':
    unittest.main()
