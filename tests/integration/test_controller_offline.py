from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from lab_helpers import Lab
from test_reconcile import without_nulls
from vpnctl.network import TestDestination, parse_network
from vpnctl.state import atomic_json
from vpnctl.xray import XrayAdapter, validate_config


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires a verified applied lab')
class ControllerOfflineTests(unittest.TestCase):
    def test_paths_survive_loss_of_management_without_a_running_cli(self):
        lab = Lab()
        network = parse_network(without_nulls(json.loads((lab.store.directory / 'lab/applied-network.json').read_text())))
        state = lab.store.read()
        entry = lab.ssh['entry-1'].host
        foreign = state['resources']['exit-1']['addresses']['mesh']
        client_network = replace(network, policy=replace(network.policy,
            test_destinations=network.policy.test_destinations + (TestDestination(entry, 18080, 'russian'),)))
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        config = XrayAdapter().client_config(client_network, None, state, next(iter(state['access'])), socks_port=port)
        interface = subprocess.run(['route', '-n', 'get', entry], capture_output=True, text=True, check=True).stdout
        interface = next(line.split(':', 1)[1].strip() for line in interface.splitlines() if 'interface:' in line)
        self.assertTrue(interface.startswith('bridge'))
        for outbound in config['outbounds']:
            if outbound['protocol'] == 'vless' or outbound['tag'] == 'direct':
                outbound.setdefault('streamSettings', {}).setdefault('sockopt', {})['interface'] = interface
        bundle = state['nodes']['entry-1'].get('active_geodata')
        geodata = lab.store.directory / 'geodata' / bundle if bundle else None
        engine = lab.store.directory / 'tools/xray'
        unchanged = hashlib.sha256(lab.store.path.read_bytes()).hexdigest()

        def guest(node, *args, check=True):
            result = subprocess.run(['limactl', 'shell', state['resources'][node]['name'], *args],
                                    capture_output=True, text=True, timeout=15)
            if check and result.returncode:
                self.fail(f'Lab recovery channel failed on {node}')
            return result

        def request(address):
            result = subprocess.run(['curl', '--silent', '--fail', '--max-time', '10', '--noproxy', '',
                '--proxy', f'socks5h://127.0.0.1:{port}', f'http://{address}:18080/whoami'], capture_output=True, text=True, timeout=12)
            self.assertEqual(result.returncode, 0)
            return json.loads(result.stdout)

        def management_unavailable():
            for ssh in lab.ssh.values():
                with self.assertRaises(OSError):
                    with socket.create_connection((ssh.host, ssh.port), timeout=2):
                        pass

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'config.json'
            atomic_json(path, config)
            validate_config(engine, path, geodata=geodata)
            environment = os.environ | ({'XRAY_LOCATION_ASSET': str(geodata)} if geodata else {})
            process = subprocess.Popen([str(engine), 'run', '-c', str(path)], cwd=temporary, env=environment,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            protected = []
            rule = ['-s', lab.controller_ip, '-p', 'tcp', '--dport', '22', '-m', 'comment', '--comment',
                    'vpnctl-controller-offline', '-j', 'REJECT', '--reject-with', 'tcp-reset']
            unit = 'vpnctl-lab-control-restore'
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        socket.create_connection(('127.0.0.1', port), .2).close()
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            self.fail('Independent reference client did not start')
                        time.sleep(.1)
                self.assertEqual(request(entry)['node'], 'entry-1')
                self.assertEqual(request(foreign)['peer'], foreign)
                pids = {node: guest(node, 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value').stdout.strip()
                        for node in lab.ssh}
                for node in lab.ssh:
                    existing = guest(node, 'sudo', 'iptables', '-C', 'INPUT', *rule, check=False)
                    self.assertNotEqual(existing.returncode, 0, 'Test firewall rule already exists')
                    guest(node, 'sudo', 'systemd-run', '--unit=' + unit, '--on-active=45s', '--collect',
                          '/usr/sbin/iptables', '-D', 'INPUT', *rule)
                    protected.append(node)
                    guest(node, 'sudo', 'iptables', '-I', 'INPUT', '1', *rule)
                management_unavailable()
                with ThreadPoolExecutor(2) as pool:
                    local, remote = list(pool.map(request, (entry, foreign)))
                self.assertEqual(local, {'node': 'entry-1', 'peer': lab.controller_ip})
                self.assertEqual(remote, {'node': 'exit-1', 'peer': foreign})
                management_unavailable()
                self.assertTrue(all(guest(node, 'systemctl', 'show', 'vpnctl-xray', '--property=MainPID', '--value').stdout.strip() == pid
                                    for node, pid in pids.items()))
                self.assertEqual(hashlib.sha256(lab.store.path.read_bytes()).hexdigest(), unchanged)
                report = {
                    'management_tcp_blocked_before_and_after_requests': True, 'russian_direct': True,
                    'foreign_via_cascade': True, 'server_pids_unchanged': True, 'registry_unchanged': True,
                    'client_process': 'standalone Xray with exported configuration', 'long_running_cli_required': False,
                    'scope': 'two local VMs; project SSH channel unavailable; Lima recovery channel retained',
                }
            finally:
                for node in protected:
                    deleted = guest(node, 'sudo', 'iptables', '-D', 'INPUT', *rule, check=False)
                    if deleted.returncode == 0:
                        guest(node, 'sudo', 'systemctl', 'stop', unit + '.timer', check=False)
                process.terminate()
                process.wait(timeout=5)
        for ssh in lab.ssh.values():
            with socket.create_connection((ssh.host, ssh.port), timeout=3):
                pass
        report['management_restored'] = True
        atomic_json(lab.store.directory / 'lab/controller-offline-check.json', report)
