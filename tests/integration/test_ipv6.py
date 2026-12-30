import json
import os
import unittest

from dns_helpers import DNSProbe
from lab_helpers import Lab
from vpnctl.network import DNS, Policy
from vpnctl.state import atomic_json


SERVER = '''import http.server,socket,socketserver,sys
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  data=b'{"ipv6":true}'
  self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
class Server(http.server.ThreadingHTTPServer):
 address_family=socket.AF_INET6
 def server_bind(self):
  socketserver.TCPServer.server_bind(self);self.server_name='ipv6.test';self.server_port=self.server_address[1]
Server((sys.argv[1],int(sys.argv[2])),Handler).serve_forever()
'''


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires an explicitly selected live lab')
class IPv6Tests(unittest.TestCase):
    def test_aaaa_and_direct_ipv6_are_blocked_at_client_and_entry(self):
        lab = Lab()
        address, port = '2001:db8:5650::1', 18888
        probe = DNSProbe(Policy(foreign_domains=('ipv6.test',), foreign_ips=('::/0',), ipv6='block'), DNS())
        assigned = started = False
        try:
            interfaces = json.loads(lab.remote('entry-1', 'ip', '-6', '-j', 'address', 'show', 'dev', 'lo'))
            self.assertFalse(any(item['local'] == address for interface in interfaces for item in interface.get('addr_info', [])), 'Test address already exists')
            lab.remote('entry-1', 'sudo', 'ip', '-6', 'address', 'add', address + '/128', 'dev', 'lo', 'nodad')
            assigned = True
            lab.remote('entry-1', 'sudo', 'systemd-run', '--unit=vpnctl-lab-ipv6', '--collect', '--uid=vpnlab',
                       '/usr/bin/python3', '-c', SERVER, address, str(port))
            started = True
            baseline = '''import http.client,time,sys,json
for attempt in range(30):
 try:
  conn=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=1);conn.request('GET','/whoami');reply=conn.getresponse();assert reply.status==200;print(reply.read().decode());break
 except OSError as error:
  last_error=type(error).__name__+':'+str(error.errno);time.sleep(.1)
else:print(json.dumps({'error':last_error}))
'''
            self.assertEqual(json.loads(lab.remote('entry-1', 'python3', '-c', baseline, address, str(port))), {'ipv6': True})
            probe.start()
            aaaa = probe.query('ipv6.test', kind=28)
            self.assertEqual(aaaa.get('rcode'), 0, aaaa)
            self.assertEqual(aaaa.get('answers'), 0, aaaa)
            self.assertFalse(any(probe.events('ipv6.test').values()))
            self.assertNotEqual(probe.request('[' + address + ']', port)['rc'], 0)
            probe.stop_client()
            probe.start_client(routing={'domainStrategy': 'AsIs', 'rules': [{'type': 'field', 'ip': ['::/0'], 'outboundTag': probe.entry.id}]})
            self.assertNotEqual(probe.request('[' + address + ']', port)['rc'], 0, 'Entry accepted IPv6 from a client without the block rule')
            atomic_json(lab.store.directory / 'lab/ipv6-check.json', {'baseline_reachable': True, 'aaaa_nodata': True,
                        'client_ipv6_blocked': True, 'entry_ipv6_blocked': True})
        finally:
            probe.close()
            if started:
                lab.remote('entry-1', 'sudo', 'systemctl', 'stop', 'vpnctl-lab-ipv6', check=False)
            if assigned:
                lab.remote('entry-1', 'sudo', 'ip', '-6', 'address', 'delete', address + '/128', 'dev', 'lo', check=False)


if __name__ == '__main__':
    unittest.main()
