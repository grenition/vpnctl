from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from vpnctl.adapters import CompatibilityError
from vpnctl.builtin_adapters import registry
from vpnctl.network import Policy, parse_network
from vpnctl.state import StateStore
from vpnctl.xray import XrayAdapter, ensure_secrets, validate_config, validate_listeners
from test_network import topology


def xray_network():
    data = topology()
    data["policy"]["russian_domains"] = []
    data["nodes"][0]["addresses"] = ["192.0.2.1"]
    data["nodes"][1]["addresses"] = ["192.0.2.2"]
    data["connections"][0]["options"] = {"target": "127.0.0.1:18443", "server_name": "target.test"}
    data["connections"].append({**data["connections"][0], "id": "client-entry", "node": "entry-1", "kind": "client", "sources": []})
    return parse_network(data)


class XrayTests(unittest.TestCase):
    def test_builtin_registration_supports_default_profile_export(self):
        self.assertIsInstance(registry.get("xray"), XrayAdapter)
        registry.validate(xray_network())
        with self.assertRaisesRegex(CompatibilityError, "adapter lacks"):
            registry.validate(xray_network(), export_format="unsupported")

    def test_saved_secrets_and_rendering_remain_stable(self):
        network = xray_network()
        adapter = XrayAdapter()
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / "state", network.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, network)
                credential = str(uuid.uuid4())
                state["access"][credential] = {"entries": "all"}
                store.save(state)
                original = store.path.read_bytes()
                self.assertEqual(ensure_secrets(store, network), state)
                self.assertEqual(store.path.read_bytes(), original)
            configs = [adapter.generate(network, connection, state) for connection in network.connections]
            for index, connection in enumerate(network.connections):
                self.assertEqual(adapter.generate(network, connection, state), configs[index])
            self.assertNotIn(credential.encode(), configs[0].artifacts[0].content)
            self.assertIn(credential.encode(), configs[1].artifacts[0].content)
            self.assertNotEqual(state["service_secrets"]["cascade"]["uuid"], credential)

    def test_websocket_ingress_is_loopback_only_and_scoped_to_entry(self):
        from vpnctl.network import Publication
        network = replace(xray_network(), publication=Publication('entry-1', 'https://vpn.example', websocket_port=10443))
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / 'state', network.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, network)
            allowed, other = str(uuid.uuid4()), str(uuid.uuid4())
            state['access'] = {allowed: {'entries': ['entry-1']}, other: {'entries': ['another-entry']}}
            result = XrayAdapter().generate(network, network.connections[1], state)
            config = json.loads(result.artifacts[0].content)
            listener = next(i for i in config['inbounds'] if i['tag'] == 'subscription-ws')
            self.assertEqual((listener['listen'], listener['port']), ('127.0.0.1', 10443))
            self.assertEqual(listener['settings']['clients'], [{'id': allowed}])
            self.assertEqual(listener['streamSettings']['wsSettings']['path'], '/vpn-stream')
            self.assertEqual([r for r in config['routing']['rules'] if r.get('outboundTag') == 'dns-handler'],
                             [{'type': 'field', 'inboundTag': ['subscription-ws'], 'ip': ['1.1.1.1', '77.88.8.8'],
                               'port': '53', 'network': 'tcp,udp', 'outboundTag': 'dns-handler'}])
            exit_config = XrayAdapter().generate(network, network.connections[0], state)
            self.assertNotIn(b'dns-handler', exit_config.artifacts[0].content)

    def test_overlapping_listeners_rejected_before_secret_changes(self):
        network = xray_network()
        original = network.connections[0]
        for listen in ("0.0.0.0", "192.0.2.2", "::"):
            candidate = replace(network, connections=network.connections + (replace(original, id="conflict", listen=listen),))
            with self.subTest(listen=listen), self.assertRaisesRegex(CompatibilityError, "Listener conflict"):
                validate_listeners(candidate)

    def test_dns_interception_tracks_client_inbounds_and_reserves_internal_tags(self):
        network = xray_network()
        adapter = XrayAdapter()
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / 'state', network.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, network)
            credential = str(uuid.uuid4())
            state['access'][credential] = {'entries': 'all'}
            inbounds = ({'tag': 'tunnel', 'protocol': 'tun', 'settings': {'name': 'vpnctl-test'}},)
            config = adapter.client_config(network, network.connections[1], state, credential, inbounds=inbounds)
            self.assertEqual(config['routing']['rules'][0]['inboundTag'], ['tunnel'])
            self.assertEqual(config['routing']['rules'][0]['network'], 'tcp,udp')
            for invalid in ((), ({'tag': 'resolved-foreign'},), ({'tag': 'same'}, {'tag': 'same'})):
                with self.assertRaises(CompatibilityError):
                    adapter.client_config(network, network.connections[1], state, credential, inbounds=invalid)

    @unittest.skipUnless(os.environ.get("VPNCTL_XRAY"), "Requires the pinned Xray binary")
    def test_configs_pass_pinned_engine_validation(self):
        network = xray_network()
        adapter = XrayAdapter()
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / "state", network.project_id)
            store.initialize()
            with store.lock():
                state = ensure_secrets(store, network)
                credential = str(uuid.uuid4())
                state["access"][credential] = {"entries": "all"}
                store.save(state)
            path = store.directory / "config.json"
            for connection in network.connections:
                path.write_bytes(adapter.generate(network, connection, state).artifacts[0].content)
                path.chmod(0o600)
                validate_config(Path(os.environ["VPNCTL_XRAY"]), path)
            path.write_text(json.dumps(adapter.client_config(network, network.connections[1], state, credential)))
            validate_config(Path(os.environ["VPNCTL_XRAY"]), path)
            domains = replace(network, policy=Policy(russian_domains=("ru.test",), foreign_domains=("foreign.test",)))
            for connection in domains.connections:
                path.write_bytes(adapter.generate(domains, connection, state).artifacts[0].content)
                validate_config(Path(os.environ["VPNCTL_XRAY"]), path)
            path.write_text(json.dumps(adapter.client_config(domains, domains.connections[1], state, credential)))
            validate_config(Path(os.environ["VPNCTL_XRAY"]), path)


if __name__ == "__main__":
    unittest.main()
