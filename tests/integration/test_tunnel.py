from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import unittest

from lab_helpers import Lab
from vpnctl.access import issue
from vpnctl.ansible import run_playbook
from vpnctl.network import Connection, Policy, TestDestination
from vpnctl.state import atomic_json
from vpnctl.xray import ENGINE_VERSION, XrayAdapter, ensure_secrets, validate_config


@unittest.skipUnless(os.environ.get("VPNCTL_TEST_LAB") == "1", "Requires an explicitly selected live lab")
class TunnelTests(unittest.TestCase):
    def test_issued_access_crosses_both_nodes(self):
        lab = Lab()
        executable = lab.store.directory / "tools/xray"
        destination = lab.state["resources"]["exit-1"]["addresses"]["mesh"]
        options = {"target": "127.0.0.1:18443", "server_name": "target.test"}
        entry = Connection("probe-entry", "entry-1", "xray", "vless", "raw", "reality", 19443, options=options)
        exit_connection = Connection("probe-exit", "exit-1", "xray", "vless", "raw", "reality", 19443,
                                     sources=("entry-1",), kind="service", options=options)
        network = replace(lab.network, connections=(entry, exit_connection), policy=Policy(test_destinations=(TestDestination(destination, 18080, "foreign"),)))
        credential = next(iter(lab.state["access"]), None) or issue(lab.store, network)
        with lab.store.lock():
            state = ensure_secrets(lab.store, network)
        adapter = XrayAdapter()
        configs = {link.node: json.loads(adapter.generate(network, link, state).artifacts[0].content) for link in network.connections}
        variables = {"vpnctl_probe_enabled": True, "vpnctl_probe_configs": configs, "vpnctl_probe_port": entry.port,
                     "vpnctl_probe_sources": lab.variables["vpnctl_base_admin_cidrs"]}
        client = None
        client_path = lab.store.directory / "lab/probe-client.json"
        report = {}
        try:
            result = run_playbook(lab.root / "ansible/lab-probe.yml", lab.inventory, variables, lab.store.directory, timeout=180)
            self.assertEqual(result.returncode, 0, asdict(result))
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            atomic_json(client_path, adapter.client_config(network, entry, state, credential, socks_port=port))
            validate_config(executable, client_path)
            client = subprocess.Popen([str(executable), "run", "-config", str(client_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 10
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    if client.poll() is not None or time.monotonic() > deadline:
                        self.fail("Pinned test client failed to start")
                    time.sleep(.1)

            def request():
                return subprocess.run(["curl", "--silent", "--fail", "--max-time", "8", "--noproxy", "",
                                       "--proxy", f"socks5h://127.0.0.1:{port}", f"http://{destination}:18080/whoami"],
                                      capture_output=True, text=True, timeout=10)

            response = request()
            self.assertEqual(response.returncode, 0, "Two-node tunnel request failed")
            self.assertEqual(json.loads(response.stdout), {"node": "exit-1", "peer": destination})
            report["path"] = {"nodes": ["entry-1", "exit-1"], "destination": "exit-1", "observed_peer": destination}
            lab.remote("exit-1", "sudo", "systemctl", "stop", "vpnctl-lab-probe")
            self.assertNotEqual(request().returncode, 0, "Request bypassed the stopped exit")
            report["exit_required"] = True
            lab.remote("entry-1", "sudo", "systemctl", "stop", "vpnctl-lab-probe")
            self.assertNotEqual(request().returncode, 0, "Request bypassed the stopped entry")
            report["entry_required"] = True
            report["versions"] = {
                "client": subprocess.check_output([str(executable), "version"], text=True).splitlines()[0],
                "lima": subprocess.check_output(["limactl", "--version"], text=True).strip(),
                "ansible": subprocess.check_output([str(lab.root / ".venv/bin/ansible"), "--version"], text=True).splitlines()[0],
                "nodes": {node.id: {"xray": lab.remote(node.id, f"/usr/local/lib/vpnctl/xray/{ENGINE_VERSION}/xray", "version").splitlines()[0],
                                     "os": lab.remote(node.id, "cat", "/etc/os-release")} for node in network.nodes},
            }
            atomic_json(lab.store.directory / "lab/tunnel-check.json", report)
        finally:
            if client is not None:
                client.terminate()
                client.wait(timeout=10)
            for node in network.nodes:
                lab.remote(node.id, "sudo", "systemctl", "stop", "vpnctl-lab-probe", check=False)
                lab.remote(node.id, "sudo", "rm", "-f", "/etc/vpnctl/probe.json", "/etc/vpnctl/probe-resolv.conf", check=False)
                for source in variables["vpnctl_probe_sources"]:
                    lab.remote(node.id, "sudo", "ufw", "delete", "allow", "from", source, "to", "any", "port", str(entry.port), "proto", "tcp", check=False)
            client_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
