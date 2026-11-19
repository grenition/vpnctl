from dataclasses import asdict, replace
import base64
import hashlib
import json
import time

from dns_helpers import DNSProbe
from vpnctl.bundles import digest, prepare_bundle
from vpnctl.geodat import MESSAGES
from vpnctl.geodata import parse_sources
from vpnctl.network import DNS, Policy, TestDestination
from vpnctl.node_package import build_package
from vpnctl.releases import save_release
from vpnctl.xray import ENGINE_VERSION


class UpdateProbe:
    unit = 'vpnctl-geodata-test'
    root = '/etc/' + unit
    data = '/var/lib/' + unit
    port = 18765

    def __init__(self, *, lab=None, node='exit-1'):
        self.probe = DNSProbe(Policy(), DNS(), lab=lab)
        self.lab = self.probe.lab
        self.node = node
        self.address = self.lab.state['resources'][self.node]['addresses']['mesh']
        self.connection = replace(self.probe.exit, listen='127.0.0.1')
        sources = parse_sources({kind: {'provider': 'manifest', 'location': f'http://127.0.0.1:{self.port}/current/{kind}.json',
                                       'categories': {'russian': ['local'], 'foreign': ['remote'] if kind == 'geosite' else []}}
                                 for kind in ('geosite', 'geoip')}, lab=True)
        self.network = replace(self.probe.network, geodata=replace(sources, update_interval_seconds=60, update_jitter_seconds=0),
                               policy=Policy(test_destinations=(TestDestination(self.address, 18080, 'foreign'),)))
        self.files = {}
        self.metadata = {}

    def remote(self, *args, **kwargs):
        return self.lab.remote(self.node, *args, **kwargs)

    def publish(self, version, *, russian_domain='local.test'):
        sites = MESSAGES['geosite']()
        sites.entry.add(code='LOCAL').domain.add(type=2, value=russian_domain)
        sites.entry.add(code='REMOTE').domain.add(type=2, value=version + '.foreign.test')
        ips = MESSAGES['geoip']()
        ips.entry.add(code='LOCAL').cidr.add(ip=bytes([192, 0, 2, 0] if self.network.geodata.geoip.categories['foreign'] else [203, 0, 113, 0]), prefix=24)
        if self.network.geodata.geoip.categories['foreign']:
            ips.entry.add(code='REMOTE').cidr.add(ip=bytes([203, 0, 113, 180 + int(version[1:])]), prefix=32)
        self.files = {'geosite': sites.SerializeToString(), 'geoip': ips.SerializeToString()}
        documents = {}
        for kind, content in self.files.items():
            url = f'http://127.0.0.1:{self.port}/{version}/{kind}.dat'
            metadata = {'version': version, 'files': {kind + '.dat': {'url': url, 'sha256': hashlib.sha256(content).hexdigest()}}}
            self.metadata[f'http://127.0.0.1:{self.port}/current/{kind}.json'] = metadata
            documents[kind + '.dat'] = base64.b64encode(content).decode()
            documents[kind + '.json'] = base64.b64encode(json.dumps(metadata).encode()).decode()
        script = '''from pathlib import Path
import base64,json,os,sys
root=Path(sys.argv[1]);version=sys.argv[2]
folder=root/version;folder.mkdir(parents=True,exist_ok=True)
for name,body in json.loads(sys.argv[3]).items():
 p=folder/name;p.write_bytes(base64.b64decode(body));p.chmod(0o644)
link=root/'.next';link.unlink(missing_ok=True);link.symlink_to(version);os.replace(link,root/'current')
'''
        self.remote('sudo', 'python3', '-c', script, self.data + '/provider', version, json.dumps(documents))

    def prepare(self, network=None, *, direct_allow=()):
        network = network or self.network
        server = json.loads(self.probe.adapter.generate(network, self.connection, self.probe.state).artifacts[0].content)
        if direct_allow:
            direct = next(item for item in server['outbounds'] if item['tag'] == 'direct')
            direct['settings']['finalRules'].extend(direct_allow)
        outbound = self.probe.adapter.outbound(network, self.connection, self.probe.state,
                                               self.probe.state['service_secrets'][self.connection.id]['uuid'], client=False)
        outbound['settings']['vnext'][0]['address'] = '127.0.0.1'
        check = {'inbounds': [{'listen': '127.0.0.1', 'port': 10829, 'protocol': 'socks'}], 'outbounds': [outbound]}
        release = save_release(self.lab.store.directory / 'test-releases', server, check, engine_version=ENGINE_VERSION,
                               config_revision=digest(network.canonical()), policy_revision=digest(asdict(network.policy)),
                               health=[{'url': f'http://{self.address}:18080/whoami', 'expect': {'node': self.node}}],
                               geodata_required=True, updates=network.canonical())
        def download(url, stream, limit):
            stream.write(self.files[url.rsplit('/', 1)[-1].split('.')[0]])
        bundle = prepare_bundle(network, self.lab.store.directory / 'test-geodata', lambda _: None,
                                metadata=self.metadata.__getitem__, download=download)
        return release, bundle

    def activate(self, release, bundle, *, operation='apply', observed_directory=''):
        return self.probe.play('lab-activation.yml', {
            'vpnctl_release_root': self.root, 'vpnctl_release_data': self.data, 'vpnctl_release_unit': self.unit,
            'vpnctl_release_source': str(release.path), 'vpnctl_release_id': release.id, 'vpnctl_release_updates': True,
            'vpnctl_release_bundle': {'id': bundle.manifest['bundle_id'], 'path': str(bundle.path)},
            'vpnctl_release_package_id': self.package[0], 'vpnctl_release_operation': operation,
            'vpnctl_release_observed_directory': str(observed_directory),
        }, nodes=[self.node])

    def install_updater(self, *, start_timer):
        package, path = self.package
        self.probe.play('geodata.yml', {
            'vpnctl_geodata_enabled': True, 'vpnctl_geodata_interval': 60, 'vpnctl_geodata_jitter': 0,
            'vpnctl_geodata_root': self.root, 'vpnctl_geodata_data': self.data,
            'vpnctl_geodata_engine_unit': self.unit, 'vpnctl_geodata_unit': self.unit + '-update',
            'vpnctl_geodata_package_id': package, 'vpnctl_geodata_package_source': str(path),
            'vpnctl_geodata_start_timer': start_timer,
        }, nodes=[self.node])

    def start(self):
        self.close()
        self.remote('sudo', 'rm', '-f', self.root + '/current', self.root + '/geodata-control.json', self.root + '/transaction.json')
        self.package = build_package(self.lab.store.directory / 'node-tools')
        self.install_updater(start_timer=False)
        self.publish('v1')
        release, bundle = self.prepare()
        self.activate(release, bundle)
        self.remote('sudo', 'systemd-run', '--unit=' + self.unit + '-source', '--collect', '--property=User=vpnxray',
                    '/usr/bin/python3', '-m', 'http.server', str(self.port), '--bind', '127.0.0.1',
                    '--directory', self.data + '/provider')
        self.install_updater(start_timer=True)
        return release, bundle

    def current(self):
        return json.loads(self.remote('sudo', 'cat', self.root + '/current/pair.json'))

    def pid(self):
        return self.remote('systemctl', 'show', self.unit, '--property=MainPID', '--value').strip()

    def update(self):
        self.remote('sudo', 'systemctl', 'start', self.unit + '-update', check=False)
        return json.loads(self.remote('sudo', 'cat', self.root + '/update-status.json'))

    def wait_for(self, predicate, timeout=100):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(2)
        raise AssertionError('Node update deadline exceeded')

    def close(self):
        self.remote('sudo', 'systemctl', 'disable', '--now', self.unit + '-update.timer', check=False)
        self.remote('sudo', 'systemctl', 'stop', self.unit + '-update', self.unit + '-source', self.unit, check=False)
        self.remote('sudo', 'rm', '-f', *(f'/etc/systemd/system/{name}' for name in
                    (self.unit + '.service', self.unit + '-update.service', self.unit + '-update.timer')), check=False)
        self.remote('sudo', 'systemctl', 'daemon-reload', check=False)
