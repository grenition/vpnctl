import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpnctl.ansible import DeploymentError
from vpnctl.lima import Lima
from vpnctl.network import parse_network
from vpnctl.state import StateStore
from test_network import topology


class FakeLima(Lima):
    def __init__(self, store):
        super().__init__(store)
        self.vms = {"unrelated": {"name": "unrelated", "status": "Stopped"}}
        self.networks = []
        self.calls = []
        self.host_key = "test-public-key"

    def command(self, *args):
        self.calls.append(args)
        if args[:2] == ("network", "list"):
            return "\n".join(json.dumps(network) for network in self.networks)
        if args[:2] == ("network", "create"):
            self.networks.append({"name": self.prefix, "gateway": str(self.gateway.ip), "mode": "user-v2"})
            return ""
        if args[0] == "list":
            return "\n".join(json.dumps(vm) for vm in self.vms.values())
        if args[0] == "start":
            name = args[2] if args[1] == "--name" else args[1]
            self.vms[name] = {"name": name, "status": "Running", "sshAddress": "127.0.0.1", "sshLocalPort": 60022,
                              "IdentityFile": "/tmp/key", "config": {"user": {"name": "admin"}, "networks": [{"lima": self.prefix}, {"vzNAT": True, "macAddress": "52:55:55:00:00:01"}]}}
            return ""
        if args[0] == "stop":
            self.vms[args[1]]["status"] = "Stopped"
            return ""
        if args[0] == "edit":
            self.vms[args[1]]["config"]["images"] = json.loads(args[3].removeprefix(".images = "))
            return ""
        if args[0] == "shell":
            if args[2] == "ip":
                suffix = 10 if args[1].endswith("entry-1") else 11
                return json.dumps([
                    {"ifname": "eth0", "addr_info": [{"family": "inet", "scope": "global", "local": f"192.168.108.{suffix}"}]},
                    {"ifname": "renamed-host", "address": "52:55:55:00:00:01", "addr_info": [{"family": "inet", "scope": "global", "local": f"192.168.64.{suffix}"}]},
                ])
            if args[2] == "cat":
                return f"ssh-ed25519 {self.host_key} guest"
            if args[2] == "python3":
                return ""
        if args == ("--version",):
            return "limactl version 2.3.0"
        raise AssertionError(args)

    def verify_ssh(self, node_id, ssh):
        self.calls.append(("verify-ssh", node_id, ssh.host))


class LimaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = StateStore(Path(self.temp.name) / "state", "test-network")
        self.store.initialize()
        self.provider = FakeLima(self.store)
        self.network = parse_network(topology())
        for target, value in (("platform.system", "Darwin"), ("platform.machine", "arm64")):
            mock = patch(f"vpnctl.lima.{target}", return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_repeated_up_reuses_only_owned_vms_and_checks_both_paths(self):
        first = self.provider.up(self.network)
        second = self.provider.up(self.network)
        self.assertEqual(first, second)
        self.assertEqual(len([call for call in self.provider.calls if call[0] == "start"]), 2)
        self.assertEqual(self.provider.vms["unrelated"]["status"], "Stopped")
        mesh_checks = [call for call in self.provider.calls if call[0] == "shell" and call[2] == "python3"]
        self.assertEqual(len(mesh_checks), 4)
        self.assertTrue(all(call[-1].startswith("192.168.108.") for call in mesh_checks))
        self.assertEqual(len([call for call in self.provider.calls if call[0] == "verify-ssh"]), 4)

    def test_down_preserves_registry_and_foreign_vm(self):
        self.provider.up(self.network)
        before = self.store.read()
        self.provider.vms['unrelated']['status'] = 'Running'
        self.assertEqual(self.provider.down(), ['entry-1', 'exit-1'])
        self.provider.down()
        self.assertEqual(len([call for call in self.provider.calls if call[0] == 'stop']), 2)
        self.assertEqual(self.provider.vms['unrelated']['status'], 'Running')
        self.assertEqual(self.store.read()['access'], before['access'])
        self.assertEqual(self.store.read()['service_secrets'], before['service_secrets'])
        self.provider.up(self.network)
        self.assertEqual(self.store.read(), before)

    def test_down_checks_ownership_before_stopping_any_vm(self):
        self.provider.up(self.network)
        name = self.provider.prefix + '-exit-1'
        self.provider.vms[name]['config']['networks'] = [{'lima': 'another-project'}]
        with self.assertRaisesRegex(DeploymentError, 'outside the project mesh'):
            self.provider.down()
        self.assertFalse(any(call[0] == 'stop' for call in self.provider.calls))

    def test_foreign_name_collision_and_host_key_change_fail(self):
        name = self.provider.prefix + "-entry-1"
        self.provider.vms[name] = {"name": name, "status": "Stopped"}
        with self.assertRaisesRegex(DeploymentError, "exists outside"):
            self.provider.up(self.network)
        del self.provider.vms[name]
        self.provider.up(self.network)
        self.provider.host_key = "changed-key"
        with self.assertRaisesRegex(DeploymentError, "host key changed"):
            self.provider.up(self.network)

    def test_replaced_vm_cannot_be_removed_or_stopped(self):
        self.provider.up(self.network)
        resource = self.store.read()['resources']['entry-1']
        self.provider.host_key = 'replacement'
        with self.assertRaisesRegex(DeploymentError, 'host key'):
            self.provider.remove('entry-1', resource)
        with self.assertRaisesRegex(DeploymentError, 'host key'):
            self.provider.down()
        self.assertFalse(any(call[0] in ('stop', 'delete') for call in self.provider.calls))

    def test_existing_subnet_overlap_fails_before_creation(self):
        self.provider.networks.append({"name": "foreign-network", "gateway": "192.168.108.254", "netmask": "255.255.255.0"})
        with self.assertRaisesRegex(DeploymentError, "overlaps"):
            self.provider.up(self.network)
        self.assertEqual(set(self.provider.vms), {"unrelated"})

    def test_failed_download_can_switch_pinned_image_before_disk_initialization(self):
        name = self.provider.prefix + "-entry-1"
        vm_dir = Path(self.temp.name) / "vm"
        vm_dir.mkdir()
        self.provider.vms[name] = {"name": name, "status": "Stopped", "dir": str(vm_dir), "config": {"images": [{"location": "old-image"}]}}
        with self.store.lock():
            state = self.store.read()
            state["resources"]["entry-1"] = {"provider": "lima", "name": name, "status": "creating"}
            self.store.save(state)
        self.provider.up(self.network)
        edits = [call for call in self.provider.calls if call[0] == "edit"]
        self.assertEqual(len(edits), 1)
        self.assertEqual(edits[0][1], name)
        self.assertEqual(self.store.read()["resources"]["entry-1"]["name"], name)

    def test_switching_image_never_replaces_an_initialized_disk(self):
        name = self.provider.prefix + "-entry-1"
        vm_dir = Path(self.temp.name) / "vm"
        vm_dir.mkdir()
        (vm_dir / "disk").write_bytes(b"existing disk")
        self.provider.vms[name] = {"name": name, "status": "Stopped", "dir": str(vm_dir), "config": {"images": [{"location": "old-image"}]}}
        with self.store.lock():
            state = self.store.read()
            state["resources"]["entry-1"] = {"provider": "lima", "name": name, "status": "creating"}
            self.store.save(state)
        with self.assertRaisesRegex(DeploymentError, "initialized disk"):
            self.provider.up(self.network)
        self.assertFalse(any(call[0] in ("edit", "start") for call in self.provider.calls))


if __name__ == "__main__":
    unittest.main()
