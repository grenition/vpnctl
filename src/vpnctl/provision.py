from ipaddress import ip_address
from pathlib import Path
import shlex
import subprocess
import sys
from urllib.parse import urlsplit

from vpnctl.access import issue
from vpnctl.resources import PLAYBOOKS, ensure_engine, ensure_galaxy
from vpnctl.ansible import run_playbook
from vpnctl.check import check, format_check
from vpnctl.deployment import apply, management_inventory
from vpnctl.errors import VpnctlError
from vpnctl.publication import publish


def preflight(hosts, managed_nodes, network):
    users = {}
    sources = set()
    for node_id, host in hosts.items():
        identity = host.get('ansible_ssh_private_key_file')
        if not identity:
            raise VpnctlError(f'{node_id}: specify ssh.identity_file for managed SSH provisioning')
        if not Path(identity + '.pub').is_file():
            if Path(identity) != Path.home() / '.ssh/vpn' or Path(identity).exists() or not sys.stdin.isatty():
                raise VpnctlError(f'{node_id}: missing public key {identity}.pub')
            Path(identity).parent.mkdir(mode=0o700, exist_ok=True)
            subprocess.run(['ssh-keygen', '-t', 'ed25519', '-f', identity], check=True)

        options = ['-o', 'ControlPath=none', '-o', 'ConnectTimeout=6', '-p', str(host['ansible_port']),
                   *shlex.split(host['ansible_ssh_common_args'])]
        ssh = ['ssh', '-n', *options, '-i', identity]
        address = host['ansible_host']
        configured_user = host['ansible_user']
        candidates = [configured_user]
        if configured_user != 'vpnadmin':
            if node_id in managed_nodes:
                candidates.insert(0, 'vpnadmin')
            if 'root' not in candidates:
                candidates.append('root')
        for user in candidates:
            target = f'{user}@{address}'
            if subprocess.run([*ssh, target, 'true'], stderr=subprocess.DEVNULL).returncode == 0:
                break
        else:
            if node_id in managed_nodes or not sys.stdin.isatty():
                raise VpnctlError(f"{node_id}: SSH rejected the project key for {', '.join(candidates)} at {address}.")
            user = configured_user
            target = f'{user}@{address}'
            interactive = ['BatchMode=no' if arg == 'BatchMode=yes' else 'StrictHostKeyChecking=ask' if arg == 'StrictHostKeyChecking=yes' else arg for arg in options]
            print(f'{node_id}: SSH will prompt for the password for {target} to install the public key.', file=sys.stderr, flush=True)
            subprocess.run(['ssh-copy-id', '-i', identity + '.pub', *interactive, target], check=True)
            subprocess.run([*ssh, target, 'true'], check=True)
        users[node_id] = user
        result = subprocess.run([*ssh, target,
                                 'sudo -n true && . /etc/os-release && echo "$ID $VERSION_ID" && echo "$SSH_CONNECTION"'],
                                stdout=subprocess.PIPE, text=True, check=True)
        lines = result.stdout.strip().splitlines()
        if len(lines) != 2 or lines[0] != 'ubuntu 24.04':
            raise VpnctlError(f'{node_id}: vpnctl requires Ubuntu 24.04.')
        source = ip_address(lines[1].split()[0])
        sources.add(f'{source}/{source.max_prefixlen}')
        if node_id not in managed_nodes:
            ports = {link.port for link in network.connections if link.node == node_id}
            if network.publication and network.publication.node == node_id:
                ports.update([80, urlsplit(network.publication.base_url).port or 443])
                if network.publication.websocket_port:
                    ports.add(network.publication.websocket_port)
            listeners = subprocess.check_output([*ssh, target, 'ss -H -lnt'], text=True)
            busy = {int(line.split()[3].rsplit(':', 1)[1]) for line in listeners.splitlines()} & ports
            if busy:
                raise VpnctlError(f'{node_id}: ports {sorted(busy)} are already in use. Check the services running on the server.')
    return users, sorted(sources)


def provision(network, store, *, public_key=None, admin_cidrs=(), grace_seconds=86400):
    if not store.path.exists():
        store.initialize()
    if not store.read()['access']:
        issue(store, network, if_empty=True)
    ensure_engine(store.directory)
    ensure_galaxy()
    state = store.read()
    hosts = management_inventory(network, state)['all']['hosts']
    print('Checking SSH access and management addresses...', file=sys.stderr, flush=True)
    users, sources = preflight(hosts, state['nodes'], network)
    def run_with_progress(playbook, inventory, variables, directory):
        nodes = ', '.join(inventory['all']['hosts'])
        print(f'{nodes}: {playbook.stem}', file=sys.stderr, flush=True)
        return run_playbook(playbook, inventory, variables, directory)

    print('Applying node configuration...', file=sys.stderr, flush=True)
    report = apply(network, store, public_key=public_key, admin_cidrs=sorted(set(sources) | set(admin_cidrs)),
                   bootstrap_users=users, grace_seconds=grace_seconds, runner=run_with_progress)
    if not report['success']:
        return report
    print('Checking egress routes...', file=sys.stderr, flush=True)
    health = check(network, store, timeout=90)
    if not health['success']:
        raise VpnctlError(format_check(health))
    hosting = network.publication
    if hosting:
        hostname = urlsplit(hosting.base_url).hostname
        tls = Path('/etc/letsencrypt/live') / hostname
        if hosting.tls_certificate == str(tls / 'fullchain.pem') and hosting.tls_key == str(tls / 'privkey.pem'):
            hosts = management_inventory(network, store.read())['all']['hosts']
            result = run_playbook(PLAYBOOKS / 'subscription-tls.yml', {'all': {'hosts': {hosting.node: hosts[hosting.node]}}},
                                  {'subscription_host': hostname}, store.directory)
            if result.returncode:
                raise VpnctlError('Subscription certificate provisioning failed')
        from vpnctl.profiles import access_list
        report['subscriptions'] = []
        for index, (_, access) in enumerate(access_list(store.read()), 1):
            if access.get('status') == 'active':
                result = publish(network, store, access_index=index)
                report['subscriptions'].append(result['url_file'])
    return report
