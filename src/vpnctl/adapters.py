from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from vpnctl.errors import VpnctlError
from vpnctl.network import Connection, Network


class CompatibilityError(VpnctlError):
    pass


@dataclass(frozen=True)
class Capabilities:
    roles: frozenset[str]
    combinations: frozenset[tuple[str, str, str]]
    routes: frozenset[str]
    dns: frozenset[str]
    exports: frozenset[str]
    platforms: frozenset[str]
    failover: bool = False
    failover_roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Requirements:
    roles: frozenset[str]
    routes: frozenset[str]
    dns: frozenset[str]
    exports: frozenset[str]
    platforms: frozenset[str]
    failover: bool


@dataclass(frozen=True)
class Artifact:
    path: str
    content: bytes
    secret: bool = True


@dataclass(frozen=True)
class GeneratedConfig:
    artifacts: tuple[Artifact, ...]
    validation_command: tuple[str, ...]
    engine_version: str
    adapter_version: str


class Adapter(Protocol):
    name: str
    capabilities: Capabilities

    def generate(self, network: Network, connection: Connection, secrets: dict) -> GeneratedConfig: ...

    def prepare_secrets(self, store, network: Network) -> dict: ...

    def health_config(self, network: Network, connection: Connection, state: dict) -> dict: ...

    def validate_config(self, executable: Path, config: Path, *, geodata: Path | None = None) -> None: ...


class Registry:
    def __init__(self):
        self._adapters: dict[str, Adapter] = {}

    def register(self, adapter: Adapter) -> None:
        if adapter.name in self._adapters:
            raise CompatibilityError(f"Adapter {adapter.name} is already registered")
        self._adapters[adapter.name] = adapter

    def get(self, name: str) -> Adapter:
        if name not in self._adapters:
            raise CompatibilityError(f"Adapter {name} is not registered")
        return self._adapters[name]

    def validate(self, network: Network, *, export_format: str | None = 'xray-json') -> None:
        nodes = {node.id: node for node in network.nodes}
        active_entries = sum(node.role == "entry" and node.desired_state == "active" for node in network.nodes)
        active_exits = sum(node.role == "exit" and node.desired_state == "active" for node in network.nodes)
        for connection in network.connections:
            adapter = self.get(connection.adapter)
            capabilities = adapter.capabilities
            combination = (connection.protocol, connection.transport, connection.security)
            if combination not in capabilities.combinations:
                supported = ", ".join("/".join(item) for item in sorted(capabilities.combinations))
                raise CompatibilityError(f"Connection {connection.id}: unsupported protocol/transport/security; supported: {supported}")
            roles = {nodes[connection.node].role, *(nodes[source].role for source in connection.sources)}
            if connection.kind == "client":
                roles.add("client")
                if nodes[connection.node].role == "exit" and not network.policy.direct_foreign_clients:
                    raise CompatibilityError(f"Connection {connection.id}: direct foreign client access is disabled")
            required = Requirements(
                roles=frozenset(roles),
                routes=frozenset({"split", "default-foreign" if network.policy.default_route == "foreign" else "default-deny",
                                 "verified-ip", f"ipv6-{network.policy.ipv6}"}),
                dns=frozenset({"split-doh", "bootstrap", "ttl", "tun"}),
                exports=frozenset({export_format}) if connection.kind == "client" and export_format else frozenset(),
                platforms=frozenset({"linux"}),
                failover=active_entries > 1 and export_format is not None or active_exits > 1,
            )
            for field in ("roles", "routes", "dns", "exports", "platforms"):
                missing = getattr(required, field) - getattr(capabilities, field)
                if missing:
                    raise CompatibilityError(f"Connection {connection.id}: adapter lacks {field}: {', '.join(sorted(missing))}")
            failover_roles = ({'client'} if active_entries > 1 and export_format is not None else set()) | ({'entry'} if active_exits > 1 else set())
            if required.failover and not capabilities.failover and failover_roles - capabilities.failover_roles:
                raise CompatibilityError(f"Connection {connection.id}: adapter lacks failover")
