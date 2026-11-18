from dataclasses import asdict, dataclass, field
from ipaddress import ip_address, ip_network
from pathlib import Path
import re
import tomllib
from urllib.parse import urlsplit

from vpnctl.errors import VpnctlError


class ConfigError(VpnctlError):
    pass


def identifier(value: object, location: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", value):
        raise ConfigError(f"{location}: expected an identifier matching [a-z][a-z0-9_-]{{0,62}}")
    return value


def text(value: object, location: str) -> str:
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ConfigError(f"{location}: expected nonempty text without control characters")
    return value


def table(value: object, location: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{location}: expected a table")
    if value.keys() - allowed:
        raise ConfigError(f"{location}: unknown fields")
    return value


def strings(value: object, location: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"{location}: expected an array")
    result = tuple(text(item, location) for item in value)
    if len(set(result)) != len(result):
        raise ConfigError(f"{location}: duplicate values")
    return result


def port(value: object, location: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ConfigError(f"{location}: expected a port between 1 and 65535")
    return value


@dataclass(frozen=True)
class SSH:
    host: str
    user: str
    port: int = 22
    identity_file: str | None = None
    known_hosts_file: str | None = None


@dataclass(frozen=True)
class Node:
    id: str
    role: str
    addresses: tuple[str, ...]
    ssh: SSH | None = None
    provider: str = "ssh"
    desired_state: str = "active"


@dataclass(frozen=True)
class Connection:
    id: str
    node: str
    adapter: str
    protocol: str
    transport: str
    security: str
    port: int
    sources: tuple[str, ...] = ()
    kind: str = "client"
    listen: str = "0.0.0.0"
    options: dict = field(default_factory=dict)


@dataclass(frozen=True)
class TestDestination:
    address: str
    port: int
    route: str


@dataclass(frozen=True)
class Policy:
    russian_domains: tuple[str, ...] = ()
    russian_ips: tuple[str, ...] = ()
    foreign_domains: tuple[str, ...] = ()
    foreign_ips: tuple[str, ...] = ()
    ipv6: str = "block"
    direct_foreign_clients: bool = False
    test_destinations: tuple[TestDestination, ...] = ()


@dataclass(frozen=True)
class Resolver:
    url: str
    bootstrap: tuple[str, ...]
    timeout_ms: int = 3000


@dataclass(frozen=True)
class DNS:
    russian: tuple[Resolver, ...] = (Resolver("https://common.dot.dns.yandex.net/dns-query", ("77.88.8.8", "77.88.8.1")),)
    foreign: tuple[Resolver, ...] = (Resolver("https://cloudflare-dns.com/dns-query", ("1.1.1.1", "1.0.0.1")),
                                   Resolver("https://dns.google/dns-query", ("8.8.8.8", "8.8.4.4")))


@dataclass(frozen=True)
class Network:
    schema_version: int
    project_id: str
    nodes: tuple[Node, ...]
    connections: tuple[Connection, ...]
    policy: Policy
    dns: DNS = DNS()

    def canonical(self) -> dict:
        result = asdict(self)
        result["nodes"] = sorted(result["nodes"], key=lambda item: item["id"])
        result["connections"] = sorted(result["connections"], key=lambda item: item["id"])
        return result


def records(value: object, location: str) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ConfigError(f"{location}: expected an array of tables")
    seen = set()
    for index, item in enumerate(value):
        name = identifier(item.get("id"), f"{location}[{index}].id")
        if name in seen:
            raise ConfigError(f"{location}: duplicate ID {name}")
        seen.add(name)
    return value


def parse_network(data: dict) -> Network:
    table(data, "network", {"schema_version", "project_id", "nodes", "connections", "policy", "dns"})
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ConfigError("network.schema_version: supported version is 1")
    project_id = identifier(data.get("project_id"), "network.project_id")
    nodes = []
    for item in records(data.get("nodes", []), "nodes"):
        location = f"nodes.{item['id']}"
        table(item, location, {"id", "role", "addresses", "ssh", "provider", "desired_state"})
        if item.get("role") not in ("entry", "exit"):
            raise ConfigError(f"{location}.role: expected entry or exit")
        provider = item.get("provider", "ssh")
        if provider not in ("ssh", "lima"):
            raise ConfigError(f"{location}.provider: expected ssh or lima")
        desired = item.get("desired_state", "active")
        if desired not in ("active", "draining", "absent"):
            raise ConfigError(f"{location}.desired_state: expected active, draining or absent")
        addresses = strings(item.get("addresses", []), f"{location}.addresses")
        for address in addresses:
            try:
                ip_address(address)
            except ValueError:
                raise ConfigError(f"{location}.addresses: expected bootstrap IP addresses") from None
        ssh = None
        if "ssh" in item:
            raw = table(item["ssh"], f"{location}.ssh", {"host", "user", "port", "identity_file", "known_hosts_file"})
            ssh = SSH(
                host=text(raw.get("host"), f"{location}.ssh.host"),
                user=identifier(raw.get("user"), f"{location}.ssh.user"),
                port=port(raw.get("port", 22), f"{location}.ssh.port"),
                identity_file=text(raw["identity_file"], f"{location}.ssh.identity_file") if "identity_file" in raw else None,
                known_hosts_file=text(raw["known_hosts_file"], f"{location}.ssh.known_hosts_file") if "known_hosts_file" in raw else None,
            )
        if provider == "ssh" and ssh is None:
            raise ConfigError(f"{location}.ssh: required for SSH nodes")
        nodes.append(Node(item["id"], item["role"], addresses, ssh, provider, desired))
    node_ids = {node.id for node in nodes}
    connections = []
    for item in records(data.get("connections", []), "connections"):
        location = f"connections.{item['id']}"
        table(item, location, {"id", "node", "adapter", "protocol", "transport", "security", "port", "sources", "kind", "listen", "options"})
        node = identifier(item.get("node"), f"{location}.node")
        sources = strings(item.get("sources", []), f"{location}.sources")
        for reference in (node, *sources):
            identifier(reference, f"{location}.reference")
            if reference not in node_ids:
                raise ConfigError(f"{location}: missing node {reference}")
        kind = item.get("kind", "client")
        if kind not in ("client", "service") or (kind == "service" and not sources):
            raise ConfigError(f"{location}.kind: expected client or service with sources")
        listen = item.get("listen", "0.0.0.0")
        try:
            ip_address(listen)
        except (ValueError, TypeError):
            raise ConfigError(f"{location}.listen: expected an IP address") from None
        options = item.get("options", {})
        if not isinstance(options, dict):
            raise ConfigError(f"{location}.options: expected a table")
        connections.append(Connection(
            id=item["id"], node=node,
            adapter=identifier(item.get("adapter"), f"{location}.adapter"),
            protocol=identifier(item.get("protocol"), f"{location}.protocol"),
            transport=identifier(item.get("transport"), f"{location}.transport"),
            security=identifier(item.get("security"), f"{location}.security"),
            port=port(item.get("port"), f"{location}.port"),
            sources=sources, kind=kind, listen=listen, options=options,
        ))
    raw = table(data.get("policy", {}), "policy", set(Policy.__dataclass_fields__))
    values = {}
    for key in ("russian_domains", "foreign_domains", "russian_ips", "foreign_ips"):
        values[key] = strings(raw.get(key, []), f"policy.{key}")
        if key.endswith("_ips"):
            for value in values[key]:
                try:
                    ip_network(value)
                except ValueError:
                    raise ConfigError(f"policy.{key}: expected canonical IP networks") from None
    ipv6 = raw.get("ipv6", "block")
    if ipv6 not in ("block", "route"):
        raise ConfigError("policy.ipv6: expected block or route")
    direct = raw.get("direct_foreign_clients", False)
    if type(direct) is not bool:
        raise ConfigError("policy.direct_foreign_clients: expected a boolean")
    destinations = raw.get("test_destinations", [])
    if not isinstance(destinations, list):
        raise ConfigError("policy.test_destinations: expected an array of tables")
    if destinations and (not nodes or any(node.provider != "lima" for node in nodes)):
        raise ConfigError("Test destinations require exclusively Lima nodes")
    tests = []
    for item in destinations:
        table(item, "policy.test_destinations", {"address", "port", "route"})
        try:
            address = ip_address(item.get("address"))
        except (ValueError, TypeError):
            raise ConfigError("Test destination requires an IP address") from None
        if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
            raise ConfigError("Test destination cannot expose loopback, metadata or link-local services")
        if item.get("route") not in ("russian", "foreign"):
            raise ConfigError("Test destination route must be russian or foreign")
        tests.append(TestDestination(str(address), port(item.get("port"), "test destination port"), item["route"]))
    raw_dns = table(data.get("dns", {}), "dns", {"russian", "foreign"})
    groups = {}
    for group, resolvers in raw_dns.items():
        if not isinstance(resolvers, list) or not resolvers:
            raise ConfigError("DNS groups require at least one resolver")
        parsed = []
        for resolver in resolvers:
            table(resolver, "DNS resolver", {"url", "bootstrap", "timeout_ms"})
            url = text(resolver.get("url"), "DNS resolver URL")
            try:
                parts = urlsplit(url)
                valid = parts.scheme == "https" and parts.hostname and parts.path and not parts.username and not parts.password and not parts.fragment
                port(parts.port or 443, "DNS resolver port")
            except ValueError:
                valid = False
            if not valid:
                raise ConfigError("DNS requires an HTTPS URL without credentials or fragments")
            bootstrap = strings(resolver.get("bootstrap", []), "DNS bootstrap")
            if not bootstrap:
                raise ConfigError("DNS requires explicit bootstrap IPs")
            for address in bootstrap:
                try:
                    ip = ip_address(address)
                except ValueError:
                    raise ConfigError("DNS bootstrap requires IP addresses") from None
                if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                    raise ConfigError("DNS bootstrap cannot use loopback, metadata or link-local addresses")
                if ipv6 == "block" and ip.version != 4:
                    raise ConfigError("IPv6-blocked policies require IPv4 DNS bootstrap")
            timeout = resolver.get("timeout_ms", 3000)
            if type(timeout) is not int or not 100 <= timeout <= 30000:
                raise ConfigError("DNS timeout_ms must be between 100 and 30000")
            parsed.append(Resolver(url, bootstrap, timeout))
        groups[group] = tuple(parsed)
    return Network(1, project_id, tuple(nodes), tuple(connections), Policy(**values, ipv6=ipv6, direct_foreign_clients=direct, test_destinations=tuple(tests)), DNS(**groups))


def load_network(path: Path) -> Network:
    try:
        with path.open("rb") as stream:
            return parse_network(tomllib.load(stream))
    except tomllib.TOMLDecodeError:
        raise ConfigError("network.toml: invalid TOML") from None
    except OSError:
        raise ConfigError("network.toml: cannot read configuration") from None
