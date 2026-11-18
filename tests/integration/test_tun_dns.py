import json
import os
import secrets
import socket
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Policy, Resolver
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION


QUERY = '''import json,socket,struct,sys
address,name,kind,transport=sys.argv[1:]
packet=struct.pack('!6H',42,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\\0'+struct.pack('!HH',int(kind),1)
def read(s,n):
 result=b''
 while len(result)<n:
  part=s.recv(n-len(result))
  if not part: raise OSError('closed')
  result+=part
 return result
with socket.socket(socket.AF_INET,socket.SOCK_STREAM if transport=='tcp' else socket.SOCK_DGRAM) as s:
 s.settimeout(15)
 s.connect((address,53))
 if transport=='tcp':
  s.sendall(struct.pack('!H',len(packet))+packet);answer=read(s,struct.unpack('!H',read(s,2))[0])
 else:
  s.send(packet);answer=s.recv(65535)
 print(json.dumps({'packet':answer.hex(),'rcode':answer[3]&15,'answers':int.from_bytes(answer[6:8],'big')}))
'''


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class TunnelDNSTests(unittest.TestCase):
    def test_native_tun_intercepts_udp_and_tcp_without_upstream_leaks(self):
        lab = Lab()
        entry = lab.state['resources']['entry-1']['addresses']['mesh']
        exit_address = lab.state['resources']['exit-1']['addresses']['mesh']
        names = {kind: secrets.token_hex(4) + '.' + kind + '.test' for kind in ('ru', 'foreign', 'unknown', 'unsupported')}
        policy = Policy(russian_domains=('ru.test', 'unsupported.test'), foreign_domains=('foreign.test',))
        dns = DNS(russian=(Resolver('https://target.test:18443/dns-query', (entry,), 5000),),
                  foreign=(Resolver('https://target.test:18443/dns-query', (exit_address,), 10000),))
        probe = DNSProbe(policy, dns)
        addresses = ('203.0.113.53', '198.51.100.53')
        tun = {'tag': 'tunnel', 'protocol': 'tun', 'settings': {'name': 'vpnctl-test', 'gateway': ['198.18.0.1/30'],
               'autoSystemRoutingTable': [address + '/32' for address in addresses], 'autoOutboundsInterface': ''}}
        socks = {'tag': 'local-socks', 'listen': '127.0.0.1', 'port': probe.client_port, 'protocol': 'socks', 'settings': {'udp': True}}
        self.assertFalse(lab.remote('entry-1', 'ip', '-j', 'link', 'show', 'vpnctl-test', check=False).strip())
        routes = lab.remote('entry-1', 'ip', '-j', 'route', 'show')
        try:
            probe.records({'entry-1': {names['ru']: [{'type': 'A', 'value': entry, 'ttl': 1}]},
                           'exit-1': {names['foreign']: [{'type': 'A', 'value': exit_address, 'ttl': 1}]}})
            probe.start(client_inbounds=(socks, tun))
            for address in addresses:
                route = json.loads(lab.remote('entry-1', 'ip', '-j', 'route', 'get', address))[0]
                self.assertEqual(route['dev'], 'vpnctl-test')
                for transport in ('udp', 'tcp'):
                    for group, expected in (('ru', entry), ('foreign', exit_address), ('unknown', None), ('unsupported', None)):
                        response = json.loads(lab.remote('entry-1', 'python3', '-c', QUERY, address, names[group],
                                                         '15' if group == 'unsupported' else '1', transport))
                        self.assertEqual(response['rcode'], 0 if expected else 5, response)
                        if expected:
                            self.assertIn(socket.inet_aton(expected), bytes.fromhex(response['packet']))
            for group in ('unknown', 'unsupported'):
                self.assertFalse(any(probe.events(names[group]).values()))
            self.assertFalse(probe.events(names['ru'])['exit-1'])
            self.assertFalse(probe.events(names['foreign'])['entry-1'])
            self.assertTrue(probe.events(names['ru'])['entry-1'])
            self.assertTrue(probe.events(names['foreign'])['exit-1'])
            atomic_json(lab.store.directory / 'lab/tun-dns-check.json', {'engine_version': ENGINE_VERSION,
                        'transport': 'native-linux-tun', 'destination_count': len(addresses), 'udp': True, 'tcp': True,
                        'unknown_refused_without_upstream': True, 'unsupported_refused_without_upstream': True,
                        'russian_direct': True, 'foreign_via_exit': True, 'happ_verified': False})
        finally:
            probe.close()
        self.assertFalse(lab.remote('entry-1', 'ip', '-j', 'link', 'show', 'vpnctl-test', check=False).strip())
        self.assertEqual(lab.remote('entry-1', 'ip', '-j', 'route', 'show'), routes)


if __name__ == '__main__':
    unittest.main()
