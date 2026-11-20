from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from vpnctl.adapters import Capabilities, CompatibilityError, GeneratedConfig, Registry
from vpnctl.network import parse_network
from vpnctl.planner import plan
from vpnctl.state import StateStore
from test_network import topology


class TestAdapter:
    name = "test-engine"
    capabilities = Capabilities(
        roles=frozenset({"entry", "exit", "client"}),
        combinations=frozenset({("test-protocol", "test-transport", "test-security")}),
        routes=frozenset({"split", "default-deny", "verified-ip", "ipv6-block"}),
        dns=frozenset({"split-doh", "bootstrap", "ttl", "tun"}),
        exports=frozenset({"xray-json"}), platforms=frozenset({"linux"}), failover=True,
    )

    def generate(self, network, connection, secrets):
        return GeneratedConfig((), ("test-engine", "validate"), "1", "1")


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.registry = Registry()
        self.adapter = TestAdapter()
        self.registry.register(self.adapter)
        self.data = topology()
        self.data["connections"][0].update(adapter="test-engine", protocol="test-protocol", transport="test-transport", security="test-security")

    def test_new_adapter_integrates_without_planner_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            state = StateStore(Path(directory) / "state", "test-network").initialize()
            report = plan(parse_network(self.data), state, self.registry)
            self.assertEqual(len(report["nodes"]), 2)

    def test_unsupported_combination_fails_before_generation(self):
        self.data["connections"][0]["transport"] = "other"
        with self.assertRaisesRegex(CompatibilityError, "unsupported protocol/transport/security"):
            self.registry.validate(parse_network(self.data))

    def test_missing_route_dns_role_export_and_failover_are_rejected(self):
        original = self.adapter.capabilities
        self.data["connections"][0].update(kind="client", node="entry-1", sources=[])
        for field in ("routes", "dns", "roles", "exports", "platforms"):
            self.adapter.capabilities = replace(original, **{field: frozenset()})
            with self.subTest(field=field), self.assertRaisesRegex(CompatibilityError, f"lacks {field}"):
                self.registry.validate(parse_network(self.data))
        self.adapter.capabilities = replace(original, failover=False)
        self.data["nodes"].append({"id": "exit-2", "role": "exit", "provider": "lima"})
        with self.assertRaisesRegex(CompatibilityError, "lacks failover"):
            self.registry.validate(parse_network(self.data))

    def test_unregistered_and_duplicate_adapters_fail(self):
        with self.assertRaises(CompatibilityError):
            Registry().validate(parse_network(self.data))
        with self.assertRaises(CompatibilityError):
            self.registry.register(TestAdapter())

    def test_failover_capability_distinguishes_server_and_client_roles(self):
        self.adapter.capabilities = replace(self.adapter.capabilities, failover=False, failover_roles=frozenset({'entry'}))
        self.data['nodes'].extend([{'id': 'exit-2', 'role': 'exit', 'provider': 'lima'},
                                   {'id': 'entry-2', 'role': 'entry', 'provider': 'lima'}])
        network = parse_network(self.data)
        self.registry.validate(network, export_format=None)
        with self.assertRaisesRegex(CompatibilityError, 'lacks failover'):
            self.registry.validate(network)


if __name__ == "__main__":
    unittest.main()
