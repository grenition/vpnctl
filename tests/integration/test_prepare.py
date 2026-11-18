from dataclasses import asdict, replace
from ipaddress import ip_interface
import os
from pathlib import Path
import shlex
import socket
import subprocess
import tempfile
import unittest

from vpnctl.ansible import inventory, run_playbook
from vpnctl.network import SSH, load_network
from vpnctl.state import StateStore, atomic_json
from vpnctl.xray import ENGINE_VERSION


@unittest.skipUnless(os.environ.get("VPNCTL_TEST_LAB") == "1", "Requires an explicitly selected live lab")
class HostPreparationTests(unittest.TestCase):
    def test_clean_hosts_hardening_and_firewall(self):
        root = Path(__file__).resolve().parents[2]
        network = load_network(root / "lab/network.toml")
        store = StateStore(root / ".vpnctl", network.project_id)
        state = store.read()
        parameters = {node.id: SSH(**state["resources"][node.id]["ssh"]) for node in network.nodes}
        generated = inventory(network, parameters)
        first = next(iter(parameters.values()))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((first.host, first.port))
            controller_ip = probe.getsockname()[0]
        variables = {
            "vpnctl_base_admin_public_key": Path(first.identity_file + ".pub").read_text(),
            "vpnctl_base_admin_cidrs": [f"{controller_ip}/32", str(ip_interface(state["resources"]["lab-network"]["gateway"]).network)],
            "vpnctl_base_listeners": [{"port": "4444", "proto": "tcp", "source": source} for source in ("0.0.0.0/0", "::/0")],
        }
        results = {}

        def remote(ssh, *argv, check=True):
            result = subprocess.run([
                "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={ssh.known_hosts_file}", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5", "-i", ssh.identity_file,
                f"{ssh.user}@{ssh.host}", shlex.join(argv),
            ], capture_output=True, text=True, timeout=60)
            if check:
                self.assertEqual(result.returncode, 0, "Remote acceptance command failed")
            return result.stdout

        with tempfile.TemporaryDirectory(dir=store.directory) as temporary:
            wrong_key = Path(temporary) / "key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(wrong_key)], check=True)
            wrong_hosts = Path(temporary) / "known_hosts"
            public = wrong_key.with_suffix(".pub").read_text().split()
            wrong_hosts.write_text("\n".join(f"{ssh.host} {public[0]} {public[1]}" for ssh in parameters.values()))
            wrong_parameters = {name: replace(ssh, known_hosts_file=str(wrong_hosts)) for name, ssh in parameters.items()}
            rejected = run_playbook(root / "ansible/prepare.yml", inventory(network, wrong_parameters), variables, store.directory, timeout=60)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertTrue(any(item.status == "unreachable" for item in rejected.nodes.values()), asdict(rejected))
            self.assertTrue(all(item.changed == 0 and item.status == "unreachable" for item in rejected.nodes.values() if item.status != "not-run"))
            results["host_key_rejected"] = asdict(rejected)

            original = remote(first, "sudo", "sshd", "-T")
            bad_access = run_playbook(root / "ansible/prepare.yml", generated,
                                      {**variables, "vpnctl_base_admin_public_key": wrong_key.with_suffix(".pub").read_text()},
                                      store.directory, timeout=1800)
            self.assertNotEqual(bad_access.returncode, 0)
            self.assertTrue(any(item.failed_action == "ansible.builtin.command" for item in bad_access.nodes.values()), asdict(bad_access))
            self.assertEqual(remote(first, "sudo", "sshd", "-T"), original)
            results["new_access_failure_preserves_ssh"] = asdict(bad_access)

        prepared = run_playbook(root / "ansible/prepare.yml", generated, variables, store.directory, timeout=1800)
        self.assertEqual(prepared.returncode, 0, asdict(prepared))
        self.assertTrue(all(item.status == "success" for item in prepared.nodes.values()))
        results["prepare"] = asdict(prepared)
        repeated = run_playbook(root / "ansible/prepare.yml", generated, variables, store.directory, timeout=1800)
        self.assertEqual(repeated.returncode, 0, asdict(repeated))
        self.assertTrue(all(item.changed == 0 for item in repeated.nodes.values()), asdict(repeated))
        results["repeat"] = asdict(repeated)
        started_services = []
        namespaces = []
        links = []
        try:
            for name, ssh in parameters.items():
                settings = remote(replace(ssh, user="vpnadmin"), "sudo", "sshd", "-T").splitlines()
                self.assertIn("passwordauthentication no", settings)
                self.assertIn("permitrootlogin no", settings)
                remote(ssh, "sudo", "fail2ban-client", "status", "sshd")
                self.assertIn("active", remote(ssh, "systemctl", "is-active", "apt-daily-upgrade.timer"))
                engine = remote(ssh, f"/usr/local/lib/vpnctl/xray/{ENGINE_VERSION}/xray", "version").splitlines()[0]
                self.assertIn(ENGINE_VERSION, engine)
                for port in (4444, 4445, 8888):
                    script = "import http.server,socket; http.server.ThreadingHTTPServer.address_family=socket.AF_INET6; http.server.ThreadingHTTPServer(('::'," + str(port) + "),http.server.BaseHTTPRequestHandler).serve_forever()"
                    remote(ssh, "sudo", "systemd-run", "--unit", f"vpnctl-test-{port}", "/usr/bin/python3", "-c", script)
                    started_services.append((ssh, port))
                ready = "import socket,time\nfor port in (4444,4445,8888):\n deadline=time.monotonic()+10\n while True:\n  try:\n   socket.create_connection(('127.0.0.1',port),1).close(); break\n  except OSError:\n   if time.monotonic()>deadline: raise\n   time.sleep(.1)"
                remote(ssh, "python3", "-c", ready)
                with socket.create_connection((ssh.host, 4444), timeout=5):
                    pass
                for port in (4445, 8888):
                    with self.assertRaises(OSError):
                        socket.create_connection((ssh.host, port), timeout=2)
                remote(ssh, "sudo", "ip", "netns", "add", "vpnctl-firewall-test")
                namespaces.append(ssh)
                remote(ssh, "sudo", "ip", "link", "add", "vpnctl-test0", "type", "veth", "peer", "name", "vpnctl-test1")
                links.append(ssh)
                remote(ssh, "sudo", "ip", "link", "set", "vpnctl-test1", "netns", "vpnctl-firewall-test")
                remote(ssh, "sudo", "ip", "-6", "addr", "add", "fd42:7650::1/64", "dev", "vpnctl-test0", "nodad")
                remote(ssh, "sudo", "ip", "link", "set", "vpnctl-test0", "up")
                remote(ssh, "sudo", "ip", "netns", "exec", "vpnctl-firewall-test", "ip", "-6", "addr", "add", "fd42:7650::2/64", "dev", "vpnctl-test1", "nodad")
                remote(ssh, "sudo", "ip", "netns", "exec", "vpnctl-firewall-test", "ip", "link", "set", "vpnctl-test1", "up")
                script = "import socket; socket.create_connection(('fd42:7650::1',4444),5).close()\ntry:\n socket.create_connection(('fd42:7650::1',8888),2).close()\nexcept OSError:\n pass\nelse:\n raise SystemExit(1)"
                remote(ssh, "sudo", "ip", "netns", "exec", "vpnctl-firewall-test", "python3", "-c", script)
                results[name] = {"ipv4": "success", "ipv6": "success", "ssh": "success", "engine": engine}

            changed_variables = {**variables, "vpnctl_base_listeners": [{"port": "4445", "proto": "tcp", "source": source} for source in ("0.0.0.0/0", "::/0")]}
            changed = run_playbook(root / "ansible/prepare.yml", generated, changed_variables, store.directory, timeout=1800)
            self.assertEqual(changed.returncode, 0, asdict(changed))
            for ssh in parameters.values():
                with socket.create_connection((ssh.host, 4445), timeout=5):
                    pass
                with self.assertRaises(OSError):
                    socket.create_connection((ssh.host, 4444), timeout=2)
            results["obsolete_rule_removed"] = asdict(changed)
        finally:
            for ssh, port in started_services:
                remote(ssh, "sudo", "systemctl", "stop", f"vpnctl-test-{port}", check=False)
            for ssh in links:
                remote(ssh, "sudo", "ip", "link", "delete", "vpnctl-test0", check=False)
            for ssh in namespaces:
                remote(ssh, "sudo", "ip", "netns", "delete", "vpnctl-firewall-test", check=False)
        atomic_json(store.directory / "host-preparation.json", results)


if __name__ == "__main__":
    unittest.main()
