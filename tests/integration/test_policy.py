from dataclasses import replace
import json
import os
import socket
import subprocess
import time
import unittest

from lab_helpers import Lab
from vpnctl.network import Policy, TestDestination
from vpnctl.policy import compile_policy
from vpnctl.state import atomic_json
from vpnctl.xray import validate_config


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class RoutingTests(unittest.TestCase):
    def test_local_route_and_closed_unknown_admin_metadata_paths(self):
        lab = Lab()
        host = lab.ssh['entry-1'].host
        network = replace(lab.network, policy=Policy(test_destinations=(TestDestination(host, 18080, 'russian'),)))
        policy = compile_policy(network, 'entry', foreign_tag=None, own_addresses=(host,))
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        path = lab.store.directory / 'lab/policy-probe.json'
        atomic_json(path, {'log': {'loglevel': 'none'}, 'inbounds': [{'listen': '127.0.0.1', 'port': port, 'protocol': 'socks'}],
                          'outbounds': [{'tag': 'block', 'protocol': 'blackhole'}, {'tag': 'direct', 'protocol': 'freedom'}],
                          'routing': policy.routing})
        binary = lab.store.directory / 'tools/xray'
        validate_config(binary, path)
        process = subprocess.Popen([str(binary), 'run', '-config', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    socket.create_connection(('127.0.0.1', port), 1).close()
                    break
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail('Policy probe did not start')
                    time.sleep(.1)
            result = subprocess.run(['curl', '--silent', '--fail', '--max-time', '5', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}', f'http://{host}:18080/whoami'], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)['peer'], lab.controller_ip)
            for address, destination_port in ((host, 22), ('169.254.169.254', 80), (lab.ssh['exit-1'].host, 18080)):
                with self.subTest(address=address), socket.create_connection(('127.0.0.1', port), 2) as client:
                    client.settimeout(3)
                    client.sendall(b'\x05\x01\x00')
                    self.assertEqual(client.recv(2), b'\x05\x00')
                    client.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(address) + destination_port.to_bytes(2, 'big'))
                    response = client.recv(10)
                    if response and response[1] == 0:
                        client.sendall(b'GET /whoami HTTP/1.0\r\n\r\n')
                        self.assertEqual(client.recv(1024), b'', 'Blocked destination returned application data')
            atomic_json(lab.store.directory / 'lab/policy-check.json', {'local_route': True, 'admin_blocked': True, 'metadata_blocked': True, 'unknown_blocked': True})
        finally:
            process.terminate()
            process.wait(timeout=10)
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    unittest.main()
