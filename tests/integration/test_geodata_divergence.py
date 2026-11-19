from dataclasses import replace
import inspect
import json
import os
import unittest

from lab_helpers import Lab
from update_helpers import UpdateProbe
from vpnctl import node_check
from vpnctl.policy import compile_policy
from vpnctl.state import atomic_json


class VersionProbe(UpdateProbe):
    unit = 'vpnctl-geodata-skew-test'
    root = '/etc/' + unit
    data = '/var/lib/' + unit

    def __init__(self, lab, node):
        super().__init__(lab=lab, node=node)
        self.connection = replace(self.connection, node=node, port=27443)
        geo = self.network.geodata
        self.network = replace(self.network, connections=(self.connection,),
                               geodata=replace(geo, geoip=replace(geo.geoip, categories={'russian': ['local'], 'foreign': ['remote']})))
        self.dev = 'vctlskew0'
        self.created = False

    def prepare(self, network=None):
        # Xray's freedom socket guard also blocks documentation IPs on loopback.
        # Allow the fixture sockets here while keeping the GeoIP routing rules intact.
        return super().prepare(network, direct_allow=(
            {'action': 'allow', 'ip': ['203.0.113.181/32', '203.0.113.182/32'], 'port': '18080', 'network': 'tcp'},
        ))

    def start(self):
        self.remote('sudo', 'ip', 'link', 'add', self.dev, 'type', 'dummy')
        self.created = True
        for ip in (181, 182):
            self.remote('sudo', 'ip', 'addr', 'add', f'203.0.113.{ip}/32', 'dev', self.dev)
        self.remote('sudo', 'ip', 'link', 'set', self.dev, 'up')
        release, bundle = super().start()
        self.remote('sudo', 'systemctl', 'stop', self.unit + '-update.timer')
        return release, bundle

    def routes(self, old_bundle, *, stale):
        policy = compile_policy(self.network, 'client', foreign_tag=self.connection.id)
        # The client reads its own saved assets while the running server uses its active symlink.
        script = """import json,os,runpy,sys
from pathlib import Path
m=runpy.run_path(sys.argv[1]+'/node_runtime.py')
release=Path(sys.argv[1]+'/releases')/json.loads(Path(sys.argv[1]+'/current/pair.json').read_bytes())['release_id']
base=m['read_json'](release/'check.json')
svc=m['Service']('/usr/local/lib/vpnctl/xray/'+m['read_json'](release/'manifest.json')['engine_version']+'/xray',sys.argv[2])
import tempfile
with tempfile.TemporaryDirectory() as folder:
 p=Path(folder)
 if sys.argv[5]=='stale':
  base['routing']=json.loads(sys.argv[6])
  base['outbounds'] += json.loads(sys.argv[7])+[{'tag':'block','protocol':'blackhole'},{'tag':'direct','protocol':'freedom'}]
 m['write_json'](p/'check.json',base)
 results={}
 for ip in ('181','182'):
  try:
   svc.healthy(p,{'health':[{'url':'http://203.0.113.'+ip+':18080/whoami','expect':{'node':sys.argv[3]}}]},Path(sys.argv[4]))
   results[ip]=True
  except m['ActivationError']: results[ip]=False
 print(json.dumps(results))
"""
        return json.loads(self.remote('sudo', 'python3', '-c', script, self.root, self.unit, self.node,
                                      self.data + '/geodata/' + old_bundle, 'stale' if stale else 'server',
                                      json.dumps(policy.routing), json.dumps(policy.outbounds), timeout=60))


@unittest.skipUnless(os.environ.get('VPNCTL_TEST_LAB') == '1', 'Requires two explicit lab exit VMs')
class GeodataDivergenceTests(unittest.TestCase):
    def test_two_independent_updates_with_cached_client_lists(self):
        base = Lab()
        network = replace(base.network, nodes=base.network.nodes + (replace(next(n for n in base.network.nodes if n.role == 'exit'), id='exit-2'),))
        lab = Lab(network)
        probes = [VersionProbe(lab, node) for node in ('exit-1', 'exit-2')]
        report = {}
        try:
            initial = [p.start() for p in probes]
            for p in probes:
                p.publish('v2')
            probes[1].remote('sudo', 'systemctl', 'stop', probes[1].unit + '-source')
            for index, p in enumerate(probes):
                self.assertEqual(p.update()['success'], index == 0)
                pair = p.current()
                old = initial[index][1].manifest['bundle_id']
                self.assertEqual(pair['bundle_id'] == old, index == 1)
                manifest = json.loads(p.remote('sudo', 'cat', p.root + '/current/geodata/manifest.json'))
                versions = {k: v['version'] for k, v in manifest['files'].items()}
                self.assertEqual(set(versions.values()), {'v1' if index else 'v2'})
                diagnostic = inspect.getsource(node_check).split("if __name__ == '__main__':")[0]
                diagnostic += '\nimport sys\nprint(json.dumps(observe(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])))'
                observed = json.loads(p.remote('sudo', 'python3', '-c', diagnostic, p.root, p.data, p.unit))
                self.assertEqual(observed['geodata']['versions'], versions)
                self.assertEqual(observed['bundle_id'], pair['bundle_id'])
                server = p.routes(old, stale=False)
                stale = p.routes(old, stale=True)
                self.assertEqual(server, {'181': bool(index), '182': not index})
                self.assertEqual(stale, {'181': bool(index), '182': False})
                report[p.node] = {'versions': versions, 'bundle': pair['bundle_id'], 'server_routes': server,
                                  'cached_v1_client_routes': stale, 'candidate_source_available': index == 0, 'diagnostic_versions': observed['geodata']['versions']}
            atomic_json(lab.store.directory / 'lab/geodata-divergence-check.json', report)
        finally:
            for probe in probes:
                probe.close()
                if probe.created:
                    probe.remote('sudo', 'ip', 'link', 'del', probe.dev, check=False)
