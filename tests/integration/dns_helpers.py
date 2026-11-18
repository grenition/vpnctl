from dataclasses import asdict, replace
import hashlib
import json
import struct

from lab_helpers import Lab
from vpnctl.access import issue
from vpnctl.ansible import run_playbook
from vpnctl.network import Connection
from vpnctl.xray import XrayAdapter, ensure_secrets


DNS_QUERY = '''import json,socket,struct,sys
port,name,kind,transport=sys.argv[1:]
packet=struct.pack('!6H',42,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\\0'+struct.pack('!HH',int(kind),1)
def read(s,n):
 result=b''
 while len(result)<n:
  part=s.recv(n-len(result))
  if not part: raise OSError('closed')
  result+=part
 return result
try:
 with socket.create_connection(('127.0.0.1',int(port)),3) as s:
  s.settimeout(15)
  s.sendall(b'\\x05\\x01\\x00');read(s,2)
  if transport=='tcp':
   s.sendall(b'\\x05\\x01\\x00\\x01'+socket.inet_aton('203.0.113.53')+b'\\x00\\x35');read(s,10)
   s.sendall(struct.pack('!H',len(packet))+packet);answer=read(s,struct.unpack('!H',read(s,2))[0])
  else:
   s.sendall(b'\\x05\\x03\\x00\\x01'+b'\\0'*6);relay=read(s,10)
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    udp.settimeout(15)
    udp.sendto(b'\\0\\0\\0\\x01'+socket.inet_aton('203.0.113.53')+b'\\x00\\x35'+packet,(socket.inet_ntoa(relay[4:8]),int.from_bytes(relay[8:10],'big')))
    answer=udp.recv(65535)[10:]
  print(json.dumps({'packet':answer.hex(),'rcode':answer[3]&15,'answers':int.from_bytes(answer[6:8],'big')}))
except OSError as error:
 print(json.dumps({'error':type(error).__name__}))
'''


class DNSProbe:
    port = 19443
    client_port = 10818

    def __init__(self, policy, dns, *, lab=None):
        self.lab = lab or Lab()
        options = {'target': '127.0.0.1:18443', 'server_name': 'target.test'}
        self.entry = Connection('probe-entry', 'entry-1', 'xray', 'vless', 'raw', 'reality', self.port, options=options)
        self.exit = Connection('probe-exit', 'exit-1', 'xray', 'vless', 'raw', 'reality', self.port,
                               sources=('entry-1',), kind='service', options=options)
        self.network = replace(self.lab.network, connections=(self.entry, self.exit), policy=policy, dns=dns)
        self.credential = next(iter(self.lab.state['access']), None) or issue(self.lab.store, self.network)
        with self.lab.store.lock():
            self.state = ensure_secrets(self.lab.store, self.network)
        self.adapter = XrayAdapter()

    def play(self, name, variables, *, nodes=None):
        inventory = self.lab.inventory if nodes is None else {'all': {'hosts': {node: self.lab.inventory['all']['hosts'][node] for node in nodes}}}
        result = run_playbook(self.lab.root / 'ansible' / name, inventory,
                              {'vpnctl_probe_enabled': True, **variables}, self.lab.store.directory, timeout=180)
        if result.returncode:
            raise AssertionError(asdict(result))
        return result

    def records(self, records):
        self.play('lab-records.yml', {'vpnctl_probe_records': records})

    def start(self, *, server_hosts=None, client_routing=None, client_inbounds=None):
        configs = {link.node: json.loads(self.adapter.generate(self.network, link, self.state).artifacts[0].content) for link in self.network.connections}
        for node, hosts in (server_hosts or {}).items():
            configs[node]['dns']['hosts'] = hosts
        self.start_servers(configs)
        self.start_client(routing=client_routing, inbounds=client_inbounds)

    def start_servers(self, configs):
        self.play('lab-probe.yml', {'vpnctl_probe_configs': configs, 'vpnctl_probe_port': self.port,
                                   'vpnctl_probe_sources': self.lab.variables['vpnctl_base_admin_cidrs'],
                                   'vpnctl_probe_ca': str(self.lab.store.directory / 'lab/target.crt')}, nodes=configs)

    def start_client(self, credential=None, *, routing=None, inbounds=None, config=None):
        if config is None:
            config = self.adapter.client_config(self.network, self.entry, self.state, self.credential, socks_port=self.client_port, inbounds=inbounds)
        if routing is not None:
            config['routing'] = routing
        if credential is not None:
            next(item for item in config['outbounds'] if item['tag'] == self.entry.id)['settings']['vnext'][0]['users'][0]['id'] = credential
        self.play('lab-client.yml', {'vpnctl_probe_clients': {'entry-1': config}, 'vpnctl_probe_client_port': self.client_port,
                                    'vpnctl_probe_ca': str(self.lab.store.directory / 'lab/target.crt'),
                                    'vpnctl_probe_tun': any(item['protocol'] == 'tun' for item in config['inbounds'])})

    def stop_client(self):
        self.lab.remote('entry-1', 'sudo', 'systemctl', 'stop', 'vpnctl-lab-client', check=False)

    def query(self, name, kind=1, transport='tcp'):
        return json.loads(self.lab.remote('entry-1', 'python3', '-c', DNS_QUERY, str(self.client_port), name, str(kind), transport))

    def request(self, name, port=18080):
        script = "import subprocess,json,sys; r=subprocess.run(['curl','--silent','--fail','--max-time','10','--noproxy','','--proxy','socks5h://127.0.0.1:'+sys.argv[1],'http://'+sys.argv[2]+':'+sys.argv[3]+'/whoami'],capture_output=True,text=True); print(json.dumps({'rc':r.returncode,'body':r.stdout}))"
        return json.loads(self.lab.remote('entry-1', 'python3', '-c', script, str(self.client_port), name, str(port)))

    def events(self, name):
        digest = hashlib.sha256(name.encode()).hexdigest()
        events = {}
        for node in self.network.nodes:
            output = self.lab.remote(node.id, 'sudo', 'journalctl', '-u', 'vpnctl-lab', '--no-pager', '-o', 'cat')
            events[node.id] = [event for line in output.splitlines() if line.startswith('{"node"')
                               for event in [json.loads(line)] if event.get('name_hash') == digest]
        return events

    def close(self):
        self.stop_client()
        for node in self.network.nodes:
            self.lab.remote(node.id, 'sudo', 'systemctl', 'stop', 'vpnctl-lab-probe', check=False)
            self.lab.remote(node.id, 'sudo', 'rm', '-f', '/etc/vpnctl/probe.json', '/etc/vpnctl/probe-client.json', '/etc/vpnctl/probe-ca.crt', '/etc/vpnctl/probe-resolv.conf', check=False)
            for source in self.lab.variables['vpnctl_base_admin_cidrs']:
                self.lab.remote(node.id, 'sudo', 'ufw', 'delete', 'allow', 'from', source, 'to', 'any', 'port', str(self.port), 'proto', 'tcp', check=False)
