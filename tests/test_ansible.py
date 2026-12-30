from contextlib import redirect_stdout, redirect_stderr
from dataclasses import asdict
import io
import json
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ansible_runner
import yaml

from vpnctl.ansible import DeploymentError, inventory, run_playbook
from vpnctl.network import ConfigError, SSH, parse_network
from vpnctl.resources import PLAYBOOKS
from vpnctl.state import private_directory
from test_network import topology


class AnsibleTests(unittest.TestCase):
    def test_base_role_installs_curl_for_route_checks(self):
        tasks = yaml.safe_load((PLAYBOOKS / 'roles/vpnctl_base/tasks/main.yml').read_text())
        packages = [task['ansible.builtin.apt']['name'] for task in tasks if 'ansible.builtin.apt' in task]
        self.assertTrue(any('curl' in names for names in packages))

    def test_ssh_via_keeps_both_hosts_pinned_and_selects_current_jump_user(self):
        data = topology()
        for index, node in enumerate(data['nodes'], 1):
            node.update(provider='ssh', ssh={'user': 'root', 'host': f'192.0.2.{index}',
                        'identity_file': '/tmp/test key', 'known_hosts_file': '/tmp/pins'})
        entry, exit_node = data['nodes']
        exit_node['ssh']['via'] = entry['id']
        network = parse_network(data)
        for users, expected in (({}, 'root'), ({entry['id']: 'vpnadmin'}, 'vpnadmin')):
            hosts = inventory(network, users=users)['all']['hosts']
            args = shlex.split(hosts[exit_node['id']]['ansible_ssh_common_args'])
            proxy = shlex.split(next(arg.removeprefix('ProxyCommand=') for arg in args if arg.startswith('ProxyCommand=')))
            self.assertIn('StrictHostKeyChecking=yes', args)
            self.assertIn('StrictHostKeyChecking=yes', proxy)
            self.assertIn('ForwardAgent=no', proxy)
            self.assertIn('/tmp/test key', proxy)
            self.assertEqual(proxy[-4:], ['-W', '192.0.2.2:22', '--', expected + '@192.0.2.1'])
        self.assertNotIn('via', network.canonical()['nodes'][0]['ssh'])
        entry['ssh']['via'] = exit_node['id']
        with self.assertRaises(ConfigError):
            parse_network(data)

    def test_inventory_comes_only_from_topology_and_provider_ssh(self):
        network = parse_network(topology())
        provider = {node.id: SSH("127.0.0.1", "admin", 60000 + index, "/tmp/key", "/tmp/known hosts") for index, node in enumerate(network.nodes)}
        provider["unrelated"] = SSH("127.0.0.2", "admin")
        result = inventory(network, provider)
        self.assertEqual(set(result["all"]["hosts"]), {"entry-1", "exit-1"})
        self.assertEqual(result["all"]["hosts"]["exit-1"]["ansible_port"], 60001)
        self.assertIn("StrictHostKeyChecking=yes", result["all"]["hosts"]["entry-1"]["ansible_ssh_common_args"])
        self.assertEqual(set(result["all"]["children"]["entry"]["hosts"]), {"entry-1"})
        with self.assertRaises(DeploymentError):
            inventory(network)

    def test_real_runner_records_partial_results_without_secret_artifacts(self):
        secret = "55e704bc-3d39-4b37-8917-9b21e54188f7"
        url = f"https://example.test/{secret}.json"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "state"
            private_directory(state)
            playbook = root / "check.yml"
            playbook.write_text('''
- name: Exercise structured Runner results
  hosts: all
  gather_facts: false
  tasks:
    - name: Handle a secret without output
      ansible.builtin.debug:
        msg: "{{ test_secret }} {{ test_url }}"
      no_log: true
      diff: false
    - name: Activate validated release under node lock
      ansible.builtin.command:
        argv: [printf, '%s', '{"success": true, "release_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}']
      changed_when: false
      no_log: false
    - name: Resume geodata under node lock
      ansible.builtin.command:
        argv: [printf, '%s', '{"success": true, "changed": true, "geodata_hold": false, "release_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}']
      changed_when: false
      no_log: false
    - name: Simulate one node failing
      ansible.builtin.fail:
        msg: "{{ test_secret }}"
      when: inventory_hostname == 'exit-1'
      no_log: true
      diff: false
''')
            generated = {"all": {"hosts": {name: {"ansible_connection": "local"} for name in ("entry-1", "exit-1")}}}
            captured = io.StringIO()
            observed_arguments = []
            observed_events = []
            actual_run = ansible_runner.interface.init_runner

            def inspect_run(**kwargs):
                observed_arguments.append({k: v for k, v in kwargs.items() if k != "event_handler"})
                handler = kwargs["event_handler"]

                def inspect_event(event):
                    observed_events.append(event)
                    return handler(event)

                kwargs["event_handler"] = inspect_event
                return actual_run(**kwargs)

            with patch("vpnctl.ansible.ansible_runner.interface.init_runner", side_effect=inspect_run), redirect_stdout(captured), redirect_stderr(captured):
                result = run_playbook(playbook, generated, {"test_secret": secret, "test_url": url}, state, timeout=30)
            self.assertEqual(result.nodes["entry-1"].status, "success", asdict(result))
            self.assertEqual(result.nodes["exit-1"].status, "failed", asdict(result))
            self.assertEqual(result.nodes["exit-1"].failed_action, "ansible.builtin.fail")
            self.assertTrue(result.nodes['entry-1'].activation['success'])
            self.assertFalse(result.nodes['entry-1'].activation['geodata_hold'])
            self.assertNotEqual(result.returncode, 0)
            for output in (captured.getvalue(), json.dumps(observed_arguments), json.dumps(observed_events), json.dumps(asdict(result))):
                self.assertNotIn(secret, output)
                self.assertNotIn(url, output)
            artifacts = list((state / "runs").rglob("*"))
            self.assertEqual([p.name for p in artifacts], ["last-result.json"])
            for artifact in artifacts:
                self.assertNotIn(secret, artifact.read_text())
                self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
