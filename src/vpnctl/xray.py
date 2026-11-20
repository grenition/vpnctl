import base64
from copy import deepcopy
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
import subprocess
import uuid

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from vpnctl.adapters import Artifact, Capabilities, CompatibilityError, GeneratedConfig
from vpnctl.dns import compile_dns
from vpnctl.failover import install_group, path_group
from vpnctl.network import Connection, Network
from vpnctl.policy import compile_policy
from vpnctl.state import StateError, StateStore


ENGINE_VERSION = "26.11.9"
RESERVED_TAGS = {'subscription-ws', 'direct', 'block', 'foreign-group', 'balance-foreign', 'available-foreign'}


def encoded(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def validate_listeners(network: Network) -> None:
    listeners = []
    for connection in network.connections:
        if connection.id in RESERVED_TAGS or connection.id.startswith(('dns-', 'doh-', 'resolve-', 'resolved-')):
            raise CompatibilityError('Connection ID conflicts with an internal routing tag')
        address = ip_address(connection.listen)
        for previous, previous_address in listeners:
            if previous.node != connection.node or previous.port != connection.port:
                continue
            overlaps = address == previous_address or (address.version == previous_address.version and (address.is_unspecified or previous_address.is_unspecified))
            overlaps |= str(address) == "::" or str(previous_address) == "::"
            if overlaps:
                raise CompatibilityError(f"Listener conflict between {previous.id} and {connection.id}")
        listeners.append((connection, address))


def ensure_secrets(store: StateStore, network: Network) -> dict:
    validate_listeners(network)
    state = store.read()
    changed = False
    for connection in network.connections:
        if connection.adapter != "xray" or connection.id in state["service_secrets"]:
            continue
        key = X25519PrivateKey.generate()
        material = {"private_key": encoded(key.private_bytes_raw()), "public_key": encoded(key.public_key().public_bytes_raw()), "short_id": secrets.token_hex(8)}
        if connection.kind == "service":
            material["uuid"] = str(uuid.uuid4())
        state["service_secrets"][connection.id] = material
        changed = True
    if changed:
        store.save(state)
    return state


def endpoint(network: Network, connection: Connection, state: dict, *, client: bool) -> str:
    node = next(node for node in network.nodes if node.id == connection.node)
    if node.addresses:
        return node.addresses[0]
    try:
        return state["resources"][node.id]["addresses"]["host" if client else "mesh"]
    except KeyError:
        raise CompatibilityError(f"Node {node.id}: connection bootstrap address is missing") from None


def reality_options(connection: Connection) -> tuple[str, str]:
    target = connection.options.get("target")
    name = connection.options.get("server_name")
    if not isinstance(target, str) or not target or not isinstance(name, str) or not name:
        raise CompatibilityError(f"Connection {connection.id}: REALITY target and server_name are required")
    return target, name


def material(state: dict, connection: Connection) -> dict:
    try:
        value = state["service_secrets"][connection.id]
        for key in ("private_key", "public_key", "short_id"):
            if not isinstance(value[key], str):
                raise KeyError(key)
        if connection.kind == "service":
            uuid.UUID(value["uuid"])
        return value
    except (KeyError, TypeError, ValueError):
        raise StateError(f"Connection {connection.id}: saved secrets are missing or invalid") from None


def outbound_flow(network: Network) -> str:
    # Vision requires an explicit opt-in to forward UDP port 443 on each outbound hop.
    return 'xtls-rprx-vision-udp443' if network.policy.default_route == 'foreign' else 'xtls-rprx-vision'


def direct_outbound(routing: dict) -> dict:
    exceptions = [
        {"action": "allow", "ip": rule["ip"], "port": rule["port"], "network": rule.get("network", "tcp,udp")}
        for rule in routing["rules"] if rule.get("outboundTag") == "direct" and "ip" in rule and "port" in rule
    ]
    return {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": exceptions}}


class XrayAdapter:
    name = "xray"
    capabilities = Capabilities(
        roles=frozenset({"entry", "exit", "client"}),
        combinations=frozenset({("vless", "raw", "reality"), ("vless", "tcp", "reality")}),
        routes=frozenset({"default-deny", "default-foreign", "split", "verified-ip", "ipv6-block"}), dns=frozenset({"split-doh", "bootstrap", "ttl", "tun"}),
        exports=frozenset({"xray-json", "vless-uri"}), platforms=frozenset({"linux"}),
        failover_roles=frozenset({'entry', 'client'}),
    )

    def prepare_secrets(self, store: StateStore, network: Network) -> dict:
        return ensure_secrets(store, network)

    def validate_config(self, executable: Path, config: Path, *, geodata: Path | None = None) -> None:
        validate_config(executable, config, geodata=geodata)

    def health_config(self, network: Network, connection: Connection, state: dict) -> dict:
        if connection.kind == 'service':
            credential = material(state, connection)['uuid']
        else:
            credential = next((key for key, access in sorted(state['access'].items())
                               if access.get('entries', 'all') == 'all' or connection.node in access['entries']), None)
            if credential is None:
                raise StateError(f'Node {connection.node}: issue access before applying its client listener')
        outbound = self.outbound(network, connection, state, credential, client=False)
        address = ip_address(connection.listen)
        outbound['settings']['vnext'][0]['address'] = ('127.0.0.1' if address.version == 4 else '::1') if address.is_unspecified else connection.listen
        return {'log': {'loglevel': 'none'}, 'inbounds': [{'tag': 'health-client', 'listen': '127.0.0.1', 'port': 10829, 'protocol': 'socks'}],
                'outbounds': [outbound]}

    def outbound(self, network: Network, connection: Connection, state: dict, credential: str, *, client: bool) -> dict:
        saved = material(state, connection)
        _, name = reality_options(connection)
        return {
            "tag": connection.id, "protocol": "vless",
            "settings": {"vnext": [{"address": endpoint(network, connection, state, client=client), "port": connection.port,
                                      "users": [{"id": credential, "encryption": "none", "flow": outbound_flow(network)}]}]},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                "fingerprint": "chrome", "serverName": name, "password": saved["public_key"], "shortId": saved["short_id"],
            }},
        }

    def generate(self, network: Network, connection: Connection, secrets: dict) -> GeneratedConfig:
        validate_listeners(network)
        node = next(node for node in network.nodes if node.id == connection.node)
        inbounds = []
        for listener in sorted(network.connections, key=lambda item: item.id):
            if listener.node != node.id or listener.adapter != self.name:
                continue
            if (listener.protocol, listener.transport, listener.security) not in self.capabilities.combinations:
                raise CompatibilityError(f"Connection {listener.id}: unsupported Xray combination")
            saved = material(secrets, listener)
            target, server_name = reality_options(listener)
            if listener.kind == "service":
                credentials = [saved["uuid"]]
            else:
                if node.role == "exit" and not network.policy.direct_foreign_clients:
                    raise CompatibilityError("Direct foreign client access is disabled")
                credentials = sorted(key for key, access in secrets["access"].items() if access.get("entries", "all") == "all" or node.id in access["entries"])
            inbounds.append({
                "tag": listener.id, "listen": listener.listen, "port": listener.port, "protocol": "vless",
                "settings": {"clients": [{"id": credential, "flow": "xtls-rprx-vision"} for credential in credentials], "decryption": "none"},
                "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                    "target": target, "serverNames": [server_name], "privateKey": saved["private_key"], "shortIds": [saved["short_id"]],
                }},
            })
        hosting = network.publication
        if hosting and hosting.node == node.id and hosting.websocket_port:
            users = [{'id': key} for key, access in sorted(secrets['access'].items())
                     if access.get('entries', 'all') == 'all' or node.id in access['entries']]
            inbounds.append({'tag': 'subscription-ws', 'listen': '127.0.0.1', 'port': hosting.websocket_port,
                             'protocol': 'vless', 'settings': {'clients': users, 'decryption': 'none'},
                             'streamSettings': {'network': 'ws', 'wsSettings': {'path': '/vpn-stream'}}})
        exits = sorted((link for link in network.connections if link.adapter == self.name and link.kind == "service" and node.id in link.sources), key=lambda item: item.id)
        group = path_group(tuple(self.outbound(network, link, secrets, material(secrets, link)["uuid"], client=False) for link in exits), network.failover)
        outbounds = [{"tag": "block", "protocol": "blackhole"}]
        outbounds.extend(group.outbounds)
        addresses = tuple(secrets.get("resources", {}).get(node.id, {}).get("addresses", {}).values())
        foreign_tag = group.target
        dns = compile_dns(network, node.role, foreign_tag=foreign_tag, inbound_tags=tuple(inbound["tag"] for inbound in inbounds))
        service_rules = [*group.rules, *dns.rules]
        if hosting and hosting.node == node.id and hosting.websocket_port:
            resolvers = sorted({group[0].bootstrap[0] for group in (network.dns.foreign, network.dns.russian) if group})
            if resolvers:
                service_rules.append({'type': 'field', 'inboundTag': ['subscription-ws'], 'ip': resolvers,
                                      'port': '53', 'network': 'tcp,udp', 'outboundTag': 'dns-handler'})
                outbounds.append({'tag': 'dns-handler', 'protocol': 'dns', 'settings': dns.handler})
        policy = compile_policy(network, node.role, foreign_tag=foreign_tag, own_addresses=node.addresses + addresses, service_rules=tuple(service_rules))
        outbounds.append(direct_outbound(policy.routing))
        outbounds.extend((*dns.outbounds, *policy.outbounds))
        config = {"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds,
                  "routing": policy.routing, "dns": dns.config}
        install_group(config, group)
        content = (json.dumps(config, sort_keys=True, indent=2) + "\n").encode()
        return GeneratedConfig((Artifact("config.json", content),), ("xray", "run", "-test", "-config", "config.json"), ENGINE_VERSION, "1")

    def client_config(self, network: Network, connection: Connection | None, state: dict, credential: str, *, socks_port: int = 10808,
                      inbounds: tuple[dict, ...] | None = None) -> dict:
        if credential not in state["access"]:
            raise StateError("Client credential has not been issued")
        scope = state['access'][credential].get('entries', 'all')
        entries = {node.id for node in network.nodes if node.role == 'entry' and node.desired_state == 'active'
                   and (scope == 'all' or node.id in scope)}
        candidates = tuple(sorted((link for link in network.connections if link.adapter == self.name and link.kind == 'client'
                                   and link.node in entries and (connection is None or link == connection)), key=lambda item: item.id))
        if not candidates:
            raise CompatibilityError('Client profile requires a permitted active entry connection')
        group = path_group(tuple(self.outbound(network, link, state, credential, client=True) for link in candidates), network.failover)
        if inbounds is None:
            inbounds = ({"tag": "test-client", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": True}},)
        tags = [item.get('tag') for item in inbounds]
        if not tags or any(not isinstance(tag, str) or not tag or tag in RESERVED_TAGS or tag.startswith(('dns-', 'resolved-')) for tag in tags) or len(set(tags)) != len(tags):
            raise CompatibilityError('Client listeners require unique nonreserved inbound tags')
        dns = compile_dns(network, "client", foreign_tag=group.target)
        ordinary_dns = {"type": "field", "inboundTag": tags, "port": "53", "network": "tcp,udp", "outboundTag": "dns-handler"}
        policy = compile_policy(network, "client", foreign_tag=group.target, service_rules=(*group.rules, ordinary_dns, *dns.rules))
        config = {
            "log": {"loglevel": "none"},
            "inbounds": deepcopy(list(inbounds)),
            "outbounds": [{"tag": "block", "protocol": "blackhole"}, direct_outbound(policy.routing),
                          {"tag": "dns-handler", "protocol": "dns", "settings": dns.handler},
                          *group.outbounds, *dns.outbounds, *policy.outbounds],
            "routing": policy.routing, "dns": dns.config,
        }
        install_group(config, group)
        return config


def validate_config(executable: Path, config: Path, *, timeout: int = 15, geodata: Path | None = None) -> None:
    try:
        version = subprocess.run([str(executable), "version"], capture_output=True, text=True, timeout=timeout, check=True)
        if not version.stdout.startswith(f"Xray {ENGINE_VERSION} "):
            raise CompatibilityError(f"Configuration checks require Xray {ENGINE_VERSION}")
        environment = os.environ | ({'XRAY_LOCATION_ASSET': str(geodata)} if geodata is not None else {})
        result = subprocess.run([str(executable), "run", "-test", "-config", str(config)], capture_output=True, timeout=timeout, env=environment)
    except (OSError, subprocess.SubprocessError):
        raise CompatibilityError("Pinned Xray validation could not run") from None
    if result.returncode:
        raise CompatibilityError("Pinned Xray rejected the configuration")
