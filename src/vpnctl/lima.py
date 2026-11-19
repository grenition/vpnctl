from dataclasses import asdict
import hashlib
from importlib.resources import files
from ipaddress import ip_address, ip_interface
import json
from pathlib import Path
import platform
import socket
import subprocess

import yaml

from vpnctl.ansible import DeploymentError
from vpnctl.network import Network, SSH, identifier
from vpnctl.state import StateStore, atomic_json, private_directory


class Lima:
    def __init__(self, store: StateStore, *, gateway: str = "192.168.108.1/24", timeout: int = 1800):
        self.store = store
        try:
            self.gateway = ip_interface(gateway)
        except ValueError:
            raise DeploymentError("Lab gateway must be an IPv4 address with a subnet prefix") from None
        if self.gateway.version != 4 or self.gateway.ip in (self.gateway.network.network_address, self.gateway.network.broadcast_address):
            raise DeploymentError("Lab gateway must be a usable IPv4 address")
        if timeout <= 0:
            raise DeploymentError("Lab timeout must be positive")
        self.timeout = timeout
        self.prefix = "vpnctl-" + hashlib.sha256(store.project_id.encode()).hexdigest()[:10]

    def command(self, *arguments: str) -> str:
        timeout = self.timeout if arguments[0] in ("start", "stop", "delete") else min(self.timeout, 30)
        try:
            result = subprocess.run(["limactl", "--tty=false", *arguments], capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            raise DeploymentError(f"Lima {arguments[0]} failed or exceeded {timeout}s") from None
        if result.returncode:
            from vpnctl.diagnostics import redact
            detail = redact(result.stderr.strip()[-2000:])
            raise DeploymentError(f"Lima {arguments[0]} failed: {detail}")
        return result.stdout

    def instances(self) -> dict:
        return {item["name"]: item for line in self.command("list", "--json").splitlines() if line.strip() for item in [json.loads(line)]}

    def ensure_network(self) -> None:
        state = self.store.read()
        key = "lab-network"
        existing = [json.loads(line) for line in self.command("network", "list", "--json").splitlines() if line.strip()]
        found = next((item for item in existing if item.get("name") == self.prefix), None)
        desired = {"name": self.prefix, "gateway": str(self.gateway)}
        recorded = state["resources"].get(key)
        if recorded is not None and recorded != desired:
            raise DeploymentError("Existing lab network differs from requested gateway")
        if found is not None and recorded is None:
            raise DeploymentError("Lab network name already exists outside this state")
        if found is not None and (found.get("mode") != "user-v2" or found.get("gateway") != str(self.gateway.ip)):
            raise DeploymentError("Lab network no longer matches its saved identity")
        if found is None:
            for item in existing:
                address = item.get("gateway")
                if address and self.gateway.network.overlaps(ip_interface(f"{address}/{item.get('netmask', '255.255.255.0')}").network):
                    raise DeploymentError("Lab subnet overlaps an existing Lima network; choose --gateway")
            state["resources"][key] = desired
            self.store.save(state)
            self.command("network", "create", self.prefix, "--mode=user-v2", "--gateway", str(self.gateway))

    def owned_instance(self, node_id, resource, instances):
        identifier(node_id, 'saved node ID')
        name = f'{self.prefix}-{node_id}'
        if resource.get('provider') != 'lima' or resource.get('name') != name:
            raise DeploymentError(f'Node {node_id}: saved VM ownership mismatch')
        instance = instances.get(name)
        if instance and not any(link.get('lima') == self.prefix for link in instance['config'].get('networks', [])):
            raise DeploymentError(f'Node {node_id}: VM is outside the project mesh')
        return instance

    def verify_instance_key(self, node_id, instance, known_hosts):
        key = self.command('shell', instance['name'], 'cat', '/etc/ssh/ssh_host_ed25519_key.pub').split()[:2]
        if not known_hosts.exists() or len(key) != 2 or known_hosts.read_text().split()[1:3] != key:
            raise DeploymentError(f'Node {node_id}: VM host key does not match the project record')

    def remove(self, node_id, resource):
        instance = self.owned_instance(node_id, resource, self.instances())
        known_hosts = self.store.directory / 'lab' / f'{node_id}.known_hosts'
        if instance:
            if instance['status'] != 'Running':
                raise DeploymentError(f'Node {node_id}: start the VM to verify its identity before removal')
            self.verify_instance_key(node_id, instance, known_hosts)
            self.command('delete', '--force', instance['name'])
        known_hosts.unlink(missing_ok=True)

    def down(self):
        with self.store.lock():
            state = self.store.read()
            existing = self.instances()
            selected = {key: self.owned_instance(key, value, existing)
                        for key, value in state['resources'].items() if value.get('provider') == 'lima' and value.get('status') != 'removed'}
            for node_id, instance in selected.items():
                if instance and instance['status'] != 'Stopped':
                    self.verify_instance_key(node_id, instance, self.store.directory / 'lab' / f'{node_id}.known_hosts')
            for node_id, instance in selected.items():
                if instance and instance['status'] != 'Stopped':
                    self.command('stop', instance['name'])
                state['resources'][node_id]['status'] = 'stopped' if instance else 'missing'
                self.store.save(state)
            return sorted(selected)

    def up(self, network: Network) -> dict[str, SSH]:
        if platform.system() != "Darwin" or platform.machine() != "arm64":
            raise DeploymentError("This pinned Lima lab requires Apple Silicon macOS")
        selected = [node for node in network.nodes if node.provider == "lima" and node.desired_state == "active"]
        if not selected:
            raise DeploymentError("No active Lima nodes exist in the topology")
        with self.store.lock():
            self.ensure_network()
            existing = self.instances()
            lab_dir = self.store.directory / "lab"
            private_directory(lab_dir)
            for node in selected:
                name = f"{self.prefix}-{node.id}"
                state = self.store.read()
                recorded = state["resources"].get(node.id)
                if name in existing and (recorded is None or recorded.get('status') == 'removed'):
                    raise DeploymentError(f"Node {node.id}: VM name exists outside this state")
                if recorded and recorded["name"] != name:
                    raise DeploymentError(f"Node {node.id}: VM identity changed")
                template = yaml.safe_load(files("vpnctl").joinpath("assets/lima.yaml").read_text())
                template["networks"] = [{"lima": self.prefix, "interface": "vpnmesh"}, {"vzNAT": True, "interface": "vpnhost"}]
                if name not in existing:
                    state["resources"][node.id] = {"provider": "lima", "name": name, "status": "creating"}
                    self.store.save(state)
                    path = lab_dir / f"{node.id}.yaml"
                    path.write_text(yaml.safe_dump(template))
                    path.chmod(0o600)
                    self.command("start", "--name", name, "--timeout", f"{self.timeout}s", str(path.resolve()))
                elif existing[name]["status"] != "Running":
                    if recorded["status"] == "creating" and existing[name]["config"]["images"] != template["images"]:
                        vm_dir = Path(existing[name]["dir"])
                        if any(path.name == "disk" or path.name.startswith(("basedisk", "diffdisk")) for path in vm_dir.iterdir()):
                            raise DeploymentError(f"Node {node.id}: cannot change the image of an initialized disk")
                        self.command("edit", name, "--set", ".images = " + json.dumps(template["images"]))
                        path = lab_dir / f"{node.id}.yaml"
                        path.write_text(yaml.safe_dump(template))
                        path.chmod(0o600)
                    self.command("start", name, "--timeout", f"{self.timeout}s")
            instances = self.instances()
            ssh_parameters = {}
            endpoints = {}
            for node in selected:
                name = f"{self.prefix}-{node.id}"
                instance = instances[name]
                addresses = json.loads(self.command("shell", name, "ip", "-j", "address", "show"))
                host_macs = {item["macAddress"].lower() for item in instance["config"]["networks"] if item.get("vzNAT")}
                mesh_addresses = set()
                host_addresses = set()
                for interface in addresses:
                    for address in interface.get("addr_info", []):
                        if address.get("family") != "inet" or address.get("scope") != "global":
                            continue
                        value = ip_address(address["local"])
                        if value in self.gateway.network:
                            mesh_addresses.add(str(value))
                        if interface.get("address", "").lower() in host_macs:
                            host_addresses.add(str(value))
                if len(mesh_addresses) != 1 or len(host_addresses) != 1 or mesh_addresses == host_addresses:
                    raise DeploymentError(f"Node {node.id}: both lab networks require an unambiguous IPv4 address")
                mesh = mesh_addresses.pop()
                host = host_addresses.pop()
                key = self.command("shell", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub").split()
                if len(key) < 2 or key[0] != "ssh-ed25519":
                    raise DeploymentError(f"Node {node.id}: unsupported host key")
                known_hosts = lab_dir / f"{node.id}.known_hosts"
                trusted = f"{host},{mesh},[{instance['sshAddress']}]:{instance['sshLocalPort']} {key[0]} {key[1]}\n"
                if known_hosts.exists():
                    previous = known_hosts.read_text().split()
                    if previous[1:3] != key[:2]:
                        raise DeploymentError(f"Node {node.id}: SSH host key changed")
                known_hosts.write_text(trusted)
                known_hosts.chmod(0o600)
                ssh = SSH(host, instance["config"]["user"]["name"], 22, instance["IdentityFile"], str(known_hosts.resolve()))
                self.verify_ssh(node.id, ssh)
                endpoints[node.id] = {"host": host, "mesh": mesh}
                ssh_parameters[node.id] = ssh
                state = self.store.read()
                state["resources"][node.id].update(status="running", ssh=asdict(ssh), addresses=endpoints[node.id])
                self.store.save(state)
            for source in selected:
                for target in selected:
                    if source.id == target.id:
                        continue
                    self.command("shell", f"{self.prefix}-{source.id}", "python3", "-c",
                                 "import socket,sys; socket.create_connection((sys.argv[1],22),5).close()",
                                 endpoints[target.id]["mesh"])
            atomic_json(lab_dir / "connectivity.json", {"status": "success", "nodes": endpoints, "lima_version": self.command("--version").strip()})
            return ssh_parameters

    def verify_ssh(self, node_id: str, ssh: SSH) -> None:
        try:
            with socket.create_connection((ssh.host, ssh.port), timeout=5):
                pass
            result = subprocess.run([
                "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={ssh.known_hosts_file}", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5", "-i", ssh.identity_file,
                "-p", str(ssh.port), f"{ssh.user}@{ssh.host}", "sudo", "-n", "true",
            ], capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            raise DeploymentError(f"Node {node_id}: host-to-VM SSH connectivity failed") from None
        if result.returncode:
            raise DeploymentError(f"Node {node_id}: verified SSH and passwordless sudo failed")
