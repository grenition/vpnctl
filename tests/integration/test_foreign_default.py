"""Exercise the generated client, entry and exit policy in a disposable Linux network namespace."""
from dataclasses import replace
import inspect
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from dns_helpers import DNS_QUERY
from vpnctl.access import issue
from vpnctl.network import DNS, Policy, Resolver, load_network
from vpnctl.state import StateStore
from vpnctl.xray import ENGINE_VERSION, XrayAdapter, ensure_secrets


def run_in_guest():
    from contextlib import ExitStack
    import hashlib
    import json
    import os
    from pathlib import Path
    import socket
    import subprocess
    import struct
    import sys
    import threading
    import tempfile
    import time

    spec = json.load(sys.stdin)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        def start(argv, name):
            log = stack.enter_context((root / (name + '.log')).open('w'))
            p = subprocess.Popen(argv, stdout=log, stderr=log, env=os.environ | {'SSL_CERT_FILE': '/etc/vpnctl-lab/target.crt'})
            def stop():
                if p.poll() is None:
                    p.terminate()
                p.wait(timeout=5)
            stack.callback(stop)
            return p

        def ready(port):
            for _ in range(100):
                try:
                    socket.create_connection(('127.0.0.1', port), timeout=.1).close()
                    return
                except OSError:
                    time.sleep(.05)
            raise AssertionError(f'Fixture port {port} did not start')

        def fetch(host, timeout=18):
            result = subprocess.run(['curl', '-fsS', '--max-time', str(timeout), '--noproxy', '', '--proxy',
                                     'socks5h://127.0.0.1:10808', f'http://{host}:18080/whoami'], capture_output=True)
            return json.loads(result.stdout)['peer'] if result.returncode == 0 else None

        def dns(name):
            result = subprocess.run([sys.executable, '-c', spec['dns_query'], '10808', name, '1', 'tcp'],
                                    capture_output=True, check=True, timeout=20)
            return json.loads(result.stdout)

        def serve_udp(server):
            while True:
                try:
                    data, peer = server.recvfrom(512)
                    if data == b'probe':
                        server.sendto(peer[0].encode(), peer)
                except OSError:
                    return

        def udp_peer(port):
            with socket.create_connection(('127.0.0.1', 10808), timeout=3) as control, control.makefile('rb') as stream:
                control.sendall(b'\x05\x01\x00')
                assert stream.read(2) == b'\x05\x00'
                control.sendall(b'\x05\x03\x00\x01' + bytes(6))
                reply = stream.read(10)
                assert reply[:4] == b'\x05\x00\x00\x01'
                relay = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], 'big'))
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(8)
                    udp.sendto(b'\0\0\0\x01' + socket.inet_aton('11.22.33.40') + struct.pack('!H', port) + b'probe', relay)
                    try:
                        packet, _ = udp.recvfrom(512)
                        return packet[10:].decode()
                    except TimeoutError:
                        return None

        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        # No external interface or default route. These simulate public origin addresses.
        for address in ('11.22.33.40', '11.22.33.41', '11.22.33.42', '11.22.33.43'):
            subprocess.run(['ip', 'addr', 'add', address + '/32', 'dev', 'lo'], check=True)
        for port in (18444, 443):
            server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            server.bind(('11.22.33.40', port))
            threading.Thread(target=serve_udp, args=(server,), daemon=True).start()
        records = {name: [{'type': 'A', 'value': address, 'ttl': 5}] for name, address in {
            'unlisted.test': '11.22.33.40', 'query.test': '11.22.33.40', 'offline.test': '11.22.33.40',
            'site.ru.test': '11.22.33.41', 'unlisted-ru-ip.test': '11.22.33.41', 'internal.test': '127.0.0.1'}.items()}
        (root / 'records.json').write_text(json.dumps({'node': 'origin', 'records': records}))
        start(['python3', '-u', '/etc/vpnctl-lab/services.py', '--config', str(root / 'records.json')], 'fixture')
        ready(18080)
        (root / 'nginx.conf').write_text(f"""daemon off; master_process off;
pid {tmp}/nginx.pid;
events {{}}
http {{ access_log off; server {{ listen 18443 ssl http2; ssl_protocols TLSv1.3;
ssl_certificate /etc/vpnctl-lab/target.crt; ssl_certificate_key /etc/vpnctl-lab/target.key;
location / {{ proxy_set_header X-Vpnctl-Peer $remote_addr; proxy_pass http://127.0.0.1:18080; }} }} }}
""")
        start(['nginx', '-c', str(root / 'nginx.conf')], 'tls')
        ready(18443)
        processes = {}
        for role, port in [('exit', 22443), ('entry', 21443), ('client', 10808)]:
            path = root / (role + '.json')
            path.write_text(json.dumps(spec[role]))
            processes[role] = start([spec['engine'], 'run', '-c', str(path)], role)
            ready(port)
        result = {host: fetch(host) for host in ('11.22.33.40', 'unlisted.test', '11.22.33.41', 'site.ru.test', 'unlisted-ru-ip.test')}
        for host in ('127.0.0.1', 'internal.test'):
            result[host] = fetch(host, timeout=4)
        answer = dns('query.test')
        result['dns_answer'] = socket.inet_aton('11.22.33.40') in bytes.fromhex(answer.get('packet', ''))
        name_hash = hashlib.sha256(b'query.test').hexdigest()
        result['resolver_peers'] = [event['peer'] for line in (root / 'fixture.log').read_text().splitlines()
                                    if line.startswith('{') and (event := json.loads(line)).get('name_hash') == name_hash]
        for port in (18444, 443):
            result[f'udp_{port}'] = udp_peer(port)
        processes['exit'].terminate()
        processes['exit'].wait(timeout=5)
        result['without_exit'] = {host: fetch(host, timeout=4) for host in ('11.22.33.40', 'unlisted.test', '11.22.33.41')}
        result['udp_without_exit'] = udp_peer(443)
        result['dns_without_exit'] = dns('offline.test').get('answers', 0)
        print(json.dumps(result))


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_NAMESPACE_VM'), 'Select a Lima VM with the installed lab fixtures')
class ForeignDefaultTests(unittest.TestCase):
    def test_unlisted_egress_dns_and_exit_failure(self):
        root = Path(__file__).resolve().parents[2]
        net = load_network(root / 'lab/routed.example.toml')
        links = tuple(replace(link, port=port, options={'target': '127.0.0.1:18443', 'server_name': 'target.test'})
                      for link, port in zip(net.connections, (21443, 22443)))
        foreign_dns = Resolver('https://target.test:18443/dns-query', ('11.22.33.42',), 10000)
        local_dns = replace(foreign_dns, bootstrap=('11.22.33.43',))
        net = replace(net, connections=links, dns=DNS(russian=(local_dns,), foreign=(foreign_dns,)),
                      policy=Policy(default_route='foreign', russian_domains=('ru.test',), russian_ips=('11.22.33.41/32',)))
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / 'state', net.project_id)
            store.initialize()
            credential = issue(store, net)
            with store.lock():
                state = ensure_secrets(store, net)
            for node in net.nodes:
                state['resources'][node.id] = {'addresses': {'mesh': '127.0.0.1', 'host': '127.0.0.1'}}
            adapter = XrayAdapter()
            spec = {role: json.loads(adapter.generate(net, link, state).artifacts[0].content)
                    for role, link in zip(('entry', 'exit'), links)}
            spec['client'] = adapter.client_config(net, None, state, credential)
        # Identify the actual egress at the origin without changing routing rules.
        for role, source in [('client', '127.0.0.10'), ('entry', '127.0.0.11'), ('exit', '127.0.0.12')]:
            next(item for item in spec[role]['outbounds'] if item['tag'] == 'direct')['sendThrough'] = source
        spec.update(dns_query=DNS_QUERY, engine=f'/usr/local/lib/vpnctl/xray/{ENGINE_VERSION}/xray')
        guest = inspect.getsource(run_in_guest) + '\nrun_in_guest()'
        remote = subprocess.run(['limactl', 'shell', os.environ['VPNCTL_TEST_NAMESPACE_VM'], 'sudo', 'unshare', '--net',
                                 'python3', '-c', guest], input=json.dumps(spec), capture_output=True, text=True, timeout=90)
        self.assertEqual(remote.returncode, 0, remote.stderr)
        result = json.loads(remote.stdout)
        self.assertEqual(result, {
            '11.22.33.40': '127.0.0.12', 'unlisted.test': '127.0.0.12',
            '11.22.33.41': '127.0.0.10', 'site.ru.test': '127.0.0.10', 'unlisted-ru-ip.test': '127.0.0.10', 'internal.test': None, '127.0.0.1': None,
            'udp_18444': '127.0.0.12', 'udp_443': '127.0.0.12',
            'dns_answer': True, 'resolver_peers': ['127.0.0.12'],
            'without_exit': {'11.22.33.40': None, 'unlisted.test': None, '11.22.33.41': '127.0.0.10'},
            'udp_without_exit': None, 'dns_without_exit': 0})
