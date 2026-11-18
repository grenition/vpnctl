import base64
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
import subprocess
import uuid

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from vpnctl.adapters import Artifact, Capabilities, CompatibilityError, GeneratedConfig
from vpnctl.network import Connection, Network
from vpnctl.policy import compile_policy
from vpnctl.state import StateError, StateStore


ENGINE_VERSION = "25.10.15"


def encoded(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def validate_listeners(network: Network) -> None:
    listeners = []
    for connection in network.connections:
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


class XrayAdapter:
    name = "xray"
    capabilities = Capabilities(
        roles=frozenset({"entry", "exit", "client"}),
        combinations=frozenset({("vless", "raw", "reality"), ("vless", "tcp", "reality")}),
        routes=frozenset({"default-deny"}), dns=frozenset(),
        exports=frozenset({"xray-json", "vless-uri"}), platforms=frozenset({"linux"}),
    )

    def outbound(self, network: Network, connection: Connection, state: dict, credential: str, *, client: bool) -> dict:
        saved = material(state, connection)
        _, name = reality_options(connection)
        return {
            "tag": connection.id, "protocol": "vless",
            "settings": {"vnext": [{"address": endpoint(network, connection, state, client=client), "port": connection.port,
                                      "users": [{"id": credential, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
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
        exits = sorted((link for link in network.connections if link.adapter == self.name and link.kind == "service" and node.id in link.sources), key=lambda item: item.id)
        if len(exits) > 1:
            raise CompatibilityError("Xray exit failover is not implemented yet")
        outbounds = [{"tag": "block", "protocol": "blackhole"}, {"tag": "direct", "protocol": "freedom"}]
        outbounds.extend(self.outbound(network, link, secrets, material(secrets, link)["uuid"], client=False) for link in exits)
        if network.policy.russian_domains or network.policy.foreign_domains:
            raise CompatibilityError("Domain routes require configured split DNS")
        addresses = tuple(secrets.get("resources", {}).get(node.id, {}).get("addresses", {}).values())
        policy = compile_policy(network, node.role, foreign_tag=exits[0].id if exits else None, own_addresses=node.addresses + addresses)
        config = {"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds,
                  "routing": policy.routing}
        content = (json.dumps(config, sort_keys=True, indent=2) + "\n").encode()
        return GeneratedConfig((Artifact("config.json", content),), ("xray", "run", "-test", "-config", "config.json"), ENGINE_VERSION, "1")

    def client_config(self, network: Network, connection: Connection, state: dict, credential: str, *, socks_port: int = 10808) -> dict:
        if credential not in state["access"]:
            raise StateError("Client credential has not been issued")
        if network.policy.russian_domains or network.policy.foreign_domains:
            raise CompatibilityError("Domain routes require configured split DNS")
        policy = compile_policy(network, "client", foreign_tag=connection.id)
        return {
            "log": {"loglevel": "none"},
            "inbounds": [{"tag": "test-client", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"tag": "block", "protocol": "blackhole"}, {"tag": "direct", "protocol": "freedom"}, self.outbound(network, connection, state, credential, client=True)],
            "routing": policy.routing,
        }


def validate_config(executable: Path, config: Path, *, timeout: int = 15) -> None:
    try:
        version = subprocess.run([str(executable), "version"], capture_output=True, text=True, timeout=timeout, check=True)
        if not version.stdout.startswith(f"Xray {ENGINE_VERSION} "):
            raise CompatibilityError(f"Configuration checks require Xray {ENGINE_VERSION}")
        result = subprocess.run([str(executable), "run", "-test", "-config", str(config)], capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        raise CompatibilityError("Pinned Xray validation could not run") from None
    if result.returncode:
        raise CompatibilityError("Pinned Xray rejected the configuration")
