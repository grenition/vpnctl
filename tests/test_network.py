from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from vpnctl.network import ConfigError, load_network, parse_network


def topology():
    return {
        "schema_version": 1,
        "project_id": "test-network",
        "nodes": [
            {"id": "entry-1", "role": "entry", "provider": "lima"},
            {"id": "exit-1", "role": "exit", "provider": "lima"},
        ],
        "connections": [{
            "id": "cascade", "node": "exit-1", "sources": ["entry-1"],
            "kind": "service", "adapter": "xray", "protocol": "vless",
            "transport": "raw", "security": "reality", "port": 443,
        }],
        "policy": {"russian_domains": ["local.test"], "foreign_ips": ["203.0.113.0/24"]},
    }


class NetworkTests(unittest.TestCase):
    def test_ssh_paths_expand_only_on_the_controller(self):
        data = topology()
        data['nodes'][0].update(provider='ssh', ssh={'host': '192.0.2.4', 'user': 'ubuntu',
                                'identity_file': '~/.ssh/vpn', 'known_hosts_file': '~/.ssh/hosts'})
        network = parse_network(data)
        ssh = network.nodes[0].ssh.local_paths()
        self.assertEqual(ssh.identity_file, str(Path.home() / '.ssh/vpn'))
        self.assertEqual(ssh.known_hosts_file, str(Path.home() / '.ssh/hosts'))
        self.assertEqual(network.canonical()['nodes'][0]['ssh']['identity_file'], '~/.ssh/vpn')

    def test_parses_independent_groups_and_connections(self):
        network = parse_network(topology())
        self.assertEqual(network.connections[0].sources, ("entry-1",))
        self.assertEqual(network.policy.ipv6, "block")
        data = topology()
        data["nodes"].append({"id": "entry-2", "role": "entry", "provider": "lima"})
        self.assertEqual(len(parse_network(data).nodes), 3)

    def test_rejects_duplicate_ids_and_missing_references(self):
        for collection in ("nodes", "connections"):
            data = topology()
            data[collection].append(deepcopy(data[collection][0]))
            with self.subTest(collection=collection), self.assertRaisesRegex(ConfigError, "duplicate ID"):
                parse_network(data)
        for field, value in (("node", "missing"), ("sources", ["missing"])):
            data = topology()
            data["connections"][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ConfigError, "missing node missing"):
                parse_network(data)

    def test_rejects_unsupported_versions_and_wrong_types(self):
        for version in (None, 2, "1", True):
            data = topology()
            data["schema_version"] = version
            with self.subTest(version=version), self.assertRaisesRegex(ConfigError, "supported version"):
                parse_network(data)
        for value in (0, 65536, True, "443"):
            data = topology()
            data["connections"][0]["port"] = value
            with self.subTest(port=value), self.assertRaises(ConfigError):
                parse_network(data)

    def test_dns_checks_and_failover_reject_port_zero(self):
        for field, settings in (
            ("dns", {"foreign": [{"url": "https://dns.test:0/dns-query", "bootstrap": ["192.0.2.53"]}]}),
            ("checks", [{"node": "entry-1", "route": "foreign", "url": "https://check.test:0/", "expect": {"ok": True}}]),
            ("failover", {"probe_url": "http://192.0.2.5:0/"}),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ConfigError, "port between 1 and 65535"):
                parse_network(topology() | {field: settings})

    def test_checks_require_a_node_id(self):
        for node in (["entry-1"], {"id": "entry-1"}):
            check = {"node": node, "route": "foreign", "url": "https://check.test/", "expect": {"ok": True}}
            with self.subTest(node=node), self.assertRaisesRegex(ConfigError, "existing node"):
                parse_network(topology() | {"checks": [check]})

    def test_toml_loading_and_safe_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-config.toml"
            path.write_text('schema_version = 1\nproject_id = "empty"\n')
            self.assertEqual(load_network(path).project_id, "empty")
            for content, message in (
                (b'secret = "sensitive-token', "Network configuration contains invalid TOML"),
                (b'\xffsensitive-token', "Network configuration must use UTF-8"),
            ):
                path.write_bytes(content)
                with self.subTest(message=message):
                    with self.assertRaises(ConfigError) as caught:
                        load_network(path)
                    self.assertEqual(str(caught.exception), message)
            path.unlink()
            with self.assertRaises(ConfigError) as caught:
                load_network(path)
            self.assertEqual(str(caught.exception), "Cannot read the network configuration file")

    def test_unknown_fields_fail_instead_of_ignoring_policy(self):
        data = topology()
        data["policy"]["foreign_ip"] = ["0.0.0.0/0"]
        with self.assertRaisesRegex(ConfigError, "unknown fields"):
            parse_network(data)


if __name__ == "__main__":
    unittest.main()
