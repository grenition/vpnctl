from dataclasses import replace
import os
import json
from pathlib import Path
import secrets
import socket
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Policy, Resolver, TestDestination
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class DNSLifecycleTests(unittest.TestCase):
    def test_cold_bootstrap_ttl_policy_change_and_tls_name(self):
        lab = Lab()
        entry = lab.state['resources']['entry-1']['addresses']['mesh']
        exit_address = lab.state['resources']['exit-1']['addresses']['mesh']
        prefix = secrets.token_hex(4)
        name, local, renewed = prefix + '.foreign.test', prefix + '.ru.test', prefix + '.new.test'
        dns = DNS(russian=(Resolver('https://target.test:18443/dns-query', (entry,), 1000),),
                  foreign=(Resolver('https://target.test:18443/dns-query', (exit_address,), 10000),))
        policy = Policy(russian_domains=('ru.test',), foreign_domains=('foreign.test',),
                        test_destinations=(TestDestination(entry, 18080, 'russian'), TestDestination(exit_address, 18080, 'foreign')))
        probe = DNSProbe(policy, dns)
        alias = prefix + '.alias.test'
        records = {'entry-1': {local: [{'type': 'A', 'value': entry, 'ttl': 1}]},
                   'exit-1': {name: [{'type': 'CNAME', 'value': alias, 'ttl': 1}], alias: [{'type': 'A', 'value': entry, 'ttl': 30}], renewed: [{'type': 'A', 'value': exit_address, 'ttl': 1}]}}
        stopped = False
        worker = None
        try:
            probe.records(records)
            probe.start()
            pid = lab.remote('entry-1', 'systemctl', 'show', 'vpnctl-lab-client', '--property=MainPID', '--value').strip()
            self.assertTrue(pid.isdecimal() and int(pid) > 0)
            resolv = lab.remote('entry-1', 'sudo', 'nsenter', '-t', pid, '-m', 'cat', '/etc/resolv.conf')
            self.assertIn('nameserver 127.0.0.2', resolv)
            first = probe.query(name)
            self.assertEqual(first.get('rcode'), 0, first)
            self.assertIn(socket.inet_aton(entry), bytes.fromhex(first['packet']))
            self.assertEqual(probe.query(local).get('rcode'), 0)

            script = """import json,sys,time
from lab_helpers import Lab
from dns_helpers import DNS_QUERY
lab=Lab();deadline=time.monotonic()+8
while time.monotonic()<deadline:
 reply=json.loads(lab.remote('entry-1','python3','-c',DNS_QUERY,sys.argv[1],sys.argv[2],'1','tcp'))
 print(json.dumps([time.monotonic(),reply]),flush=True)
 time.sleep(.1)
"""
            with tempfile.TemporaryFile(mode='w+', dir=lab.store.directory) as samples:
                worker = subprocess.Popen([sys.executable, '-c', script, str(probe.client_port), name], stdout=samples,
                                          env={**os.environ, 'PYTHONPATH': str(Path(__file__).parent)}, start_new_session=True)
                records['exit-1'][alias] = [{'type': 'A', 'value': exit_address, 'ttl': 30}]
                probe.records(records)
                updated = time.monotonic()
                self.assertEqual(worker.wait(timeout=20), 0)
                samples.seek(0)
                responses = [json.loads(line) for line in samples]
            fresh = [reply for timestamp, reply in responses if timestamp > updated + 1.5]
            self.assertTrue(fresh)
            self.assertTrue(all(reply.get('rcode') == 0 and socket.inet_aton(exit_address) in bytes.fromhex(reply['packet']) for reply in fresh), fresh)
            self.assertGreater(len(probe.events(name)['exit-1']), 1)
            lab.remote('exit-1', 'sudo', 'systemctl', 'stop', 'vpnctl-lab-target')
            stopped = True
            time.sleep(2)
            expired = probe.query(name)
            self.assertFalse(expired.get('answers', 0), 'Expired DNS answer survived upstream failure')
            lab.remote('exit-1', 'sudo', 'systemctl', 'start', 'vpnctl-lab-target')
            stopped = False
            self.assertEqual(probe.query(local).get('rcode'), 0)
            probe.stop_client()
            probe.network = replace(probe.network, policy=replace(policy, foreign_domains=('new.test',)))
            probe.start_client()
            self.assertEqual(probe.query(name).get('rcode'), 5, 'Changed policy reused a cached disallowed name')
            self.assertEqual(probe.query(renewed).get('rcode'), 0)
            probe.stop_client()
            probe.network = replace(probe.network, dns=replace(dns, foreign=(Resolver('https://wrong.test:18443/dns-query', (exit_address,), 1000),)))
            probe.start_client()
            before = probe.events(renewed)
            rejected = probe.query(renewed)
            self.assertFalse(rejected.get('answers', 0), 'TLS accepted a certificate for the wrong name')
            self.assertEqual(before, probe.events(renewed), 'Unverified TLS reached the DNS application')
            atomic_json(lab.store.directory / 'lab/dns-lifecycle-check.json', {'engine': ENGINE_VERSION,
                        'bootstrap_without_system_dns': True, 'ttl_refreshed_under_load': True, 'cname_ttl_respected': True, 'expired_not_served': True,
                        'policy_change_invalidated_cache': True, 'tls_hostname_verified': True})
        finally:
            if worker is not None and worker.poll() is None:
                os.killpg(worker.pid, signal.SIGTERM)
                worker.wait(timeout=5)
            if stopped:
                lab.remote('exit-1', 'sudo', 'systemctl', 'start', 'vpnctl-lab-target', check=False)
            probe.close()


if __name__ == '__main__':
    unittest.main()
