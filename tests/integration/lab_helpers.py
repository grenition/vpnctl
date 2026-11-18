from contextlib import contextmanager
from ipaddress import ip_interface
from pathlib import Path
import shlex
import socket
import subprocess

from vpnctl.ansible import inventory
from vpnctl.network import SSH, load_network
from vpnctl.state import StateStore


class Lab:
    def __init__(self, network=None):
        self.root = Path(__file__).resolve().parents[2]
        self.network = network or load_network(self.root / "lab/network.toml")
        self.store = StateStore(self.root / ".vpnctl", self.network.project_id)
        self.state = self.store.read()
        self.ssh = {node.id: SSH(**self.state["resources"][node.id]["ssh"]) for node in self.network.nodes}
        self.inventory = inventory(self.network, self.ssh)
        first = next(iter(self.ssh.values()))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((first.host, first.port))
            self.controller_ip = probe.getsockname()[0]
        self.variables = {
            "vpnctl_base_admin_public_key": Path(first.identity_file + ".pub").read_text(),
            "vpnctl_base_admin_cidrs": [f"{self.controller_ip}/32", str(ip_interface(self.state["resources"]["lab-network"]["gateway"]).network)],
        }

    @contextmanager
    def permit_tcp(self, node, ports, sources):
        existing = []
        for line in self.remote(node, 'sudo', 'ufw', 'show', 'added').splitlines():
            if line.startswith('ufw '):
                rule = shlex.split(line)[1:]
                existing.append(rule[:rule.index('comment')] if 'comment' in rule else rule)
        added = []
        try:
            for source in sources:
                for port in ports:
                    rule = ['allow', 'from', source, 'to', 'any', 'port', str(port), 'proto', 'tcp']
                    if rule not in existing:
                        self.remote(node, 'sudo', 'ufw', *rule, 'comment', 'vpnctl-fixture-probe')
                        added.append(rule)
            yield
        finally:
            for rule in reversed(added):
                self.remote(node, 'sudo', 'ufw', 'delete', *rule)

    def remote(self, node, *argv, check=True, timeout=60):
        ssh = self.ssh[node]
        result = subprocess.run([
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={ssh.known_hosts_file}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5", "-i", ssh.identity_file,
            "-p", str(ssh.port), f"{ssh.user}@{ssh.host}", shlex.join(argv),
        ], capture_output=True, text=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f"Acceptance command failed on {node}")
        return result.stdout
