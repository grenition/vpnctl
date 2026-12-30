from dataclasses import asdict, dataclass, field, replace
from ipaddress import ip_address, ip_network
from pathlib import Path
import re
import tomllib
from urllib.parse import SplitResult, urlsplit

from vpnctl.config import identifier, port, strings, table, text
from vpnctl.errors import ConfigError
from vpnctl.geodata import Geodata, parse_sources


@dataclass(frozen=True)
class SSH:
    host: str
    user: str
    port: int = 22
    identity_file: str | None = None
    known_hosts_file: str | None = None
    via: str | None = None

    def local_paths(self):
        return replace(self,
                       identity_file=str(Path(self.identity_file).expanduser()) if self.identity_file else None,
                       known_hosts_file=str(Path(self.known_hosts_file).expanduser()) if self.known_hosts_file else None)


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
    default_route: str = "block"

    def canonical(self) -> dict:
        values = asdict(self)
        if self.default_route == "block":
            del values["default_route"]  # Preserve existing release and geodata identities.
        return values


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
class Check:
    node: str
    route: str
    url: str
    expect: dict
    response_format: str = "json"

    def probe(self):
        result = {"url": self.url, "expect": self.expect}
        if self.response_format != "json":
            result["response_format"] = self.response_format
        return result


@dataclass(frozen=True)
class Failover:
    probe_url: str
    interval_seconds: int = 10
    timeout_seconds: int = 8
    recovery_seconds: int = 40


@dataclass(frozen=True)
class Publication:
    node: str
    base_url: str
    tls_certificate: str | None = None
    tls_key: str | None = None
    websocket_port: int | None = None


@dataclass(frozen=True)
class Network:
    schema_version: int
    project_id: str
    nodes: tuple[Node, ...]
    connections: tuple[Connection, ...]
    policy: Policy
    dns: DNS = DNS()
    geodata: Geodata | None = None
    checks: tuple[Check, ...] = ()
    failover: Failover | None = None
    publication: Publication | None = None

    def serving(self):
        nodes = tuple(node for node in self.nodes if node.desired_state == 'active')
        if len(nodes) == len(self.nodes):
            return self
        active = {node.id for node in nodes}
        if self.publication and self.publication.node not in active:
            raise ConfigError('Move the publication before retiring its host')
        links = []
        for link in self.connections:
            sources = tuple(source for source in link.sources if source in active)
            if link.node in active and (link.kind != 'service' or sources):
                links.append(replace(link, sources=sources))
        return replace(self, nodes=nodes, connections=tuple(links),
                       checks=tuple(check for check in self.checks if check.node in active))

    def canonical(self) -> dict:
        result = asdict(self)
        for node in result["nodes"]:
            if node["ssh"] and node["ssh"].get("via") is None:
                node["ssh"].pop("via", None)
        if result.get('publication') and result['publication'].get('websocket_port') is None:
            result['publication'].pop('websocket_port', None)
        result["policy"] = self.policy.canonical()
        result["checks"] = tuple({"node": item.node, "route": item.route, **item.probe()} for item in self.checks)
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


def http_port(parts: SplitResult, location: str) -> int:
    default = 443 if parts.scheme == 'https' else 80
    return port(parts.port if parts.port is not None else default, location)


def parse_network(data: dict) -> Network:
    table(data, "network", {"schema_version", "project_id", "nodes", "connections", "policy", "dns", "geodata", "checks", "failover", "publication"})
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
            raw = table(item["ssh"], f"{location}.ssh", {"host", "user", "port", "identity_file", "known_hosts_file", "via"})
            ssh = SSH(
                via=identifier(raw["via"], f"{location}.ssh.via") if "via" in raw else None,
                host=text(raw.get("host"), f"{location}.ssh.host"),
                user=identifier(raw.get("user"), f"{location}.ssh.user"),
                port=port(raw.get("port", 22), f"{location}.ssh.port"),
                identity_file=text(raw["identity_file"], f"{location}.ssh.identity_file") if "identity_file" in raw else None,
                known_hosts_file=text(raw["known_hosts_file"], f"{location}.ssh.known_hosts_file") if "known_hosts_file" in raw else None,
            )
        if provider == "ssh" and ssh is None:
            raise ConfigError(f"{location}.ssh: required for SSH nodes")
        nodes.append(Node(item["id"], item["role"], addresses, ssh, provider, desired))
    by_id = {node.id: node for node in nodes}
    for node in nodes:
        if node.ssh and node.ssh.via:
            jump = by_id.get(node.ssh.via)
            if node.provider != "ssh" or not jump or jump.provider != "ssh" or jump.ssh.via or jump.desired_state != "active":
                raise ConfigError(f"Node {node.id}: ssh.via requires a directly reachable active SSH node")
    node_ids = set(by_id)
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
    default_route = raw.get("default_route", "block")
    if default_route not in ("block", "foreign"):
        raise ConfigError("policy.default_route: expected block or foreign")
    values["default_route"] = default_route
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
                http_port(parts, "DNS resolver port")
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
    checks = []
    raw_checks = data.get('checks', [])
    if not isinstance(raw_checks, list):
        raise ConfigError('Network checks require an array')
    for item in raw_checks:
        table(item, 'check', {'node', 'route', 'url', 'expect', 'response_format'})
        node = item.get('node')
        if not isinstance(node, str) or node not in node_ids or item.get('route') not in ('russian', 'foreign'):
            raise ConfigError('Check requires an existing node and a russian or foreign route')
        url = text(item.get('url'), 'check URL')
        try:
            parts = urlsplit(url)
            valid = parts.scheme in ('http', 'https') and parts.hostname and not parts.username and not parts.password and not parts.fragment
            http_port(parts, 'check port')
        except ValueError:
            valid = False
        expected = item.get('expect')
        if not valid or not isinstance(expected, dict) or not expected or any(not isinstance(key, str) or not isinstance(value, (str, int, bool)) for key, value in expected.items()):
            raise ConfigError('Check requires an HTTP URL without credentials and expected JSON fields')
        response_format = item.get('response_format', 'json')
        if response_format not in ('json', 'cloudflare-trace'):
            raise ConfigError('Unsupported check response format')
        checks.append(Check(node, item['route'], url, expected, response_format))
    failover = None
    if 'failover' in data:
        item = table(data['failover'], 'failover', set(Failover.__dataclass_fields__))
        url = text(item.get('probe_url'), 'failover.probe_url')
        try:
            parts = urlsplit(url)
            address = ip_address(parts.hostname)
            valid = parts.scheme in ('http', 'https') and not parts.username and not parts.password and not parts.fragment
            http_port(parts, 'failover probe port')
            if ipv6 == 'block' and address.version == 6:
                valid = False
        except ValueError:
            valid = False
        if not valid:
            raise ConfigError('Failover probe requires an HTTP URL with a bootstrap IP and no credentials')
        settings = {}
        for name, default, minimum, maximum in (('interval_seconds', 10, 10, 300), ('timeout_seconds', 8, 1, 60), ('recovery_seconds', 40, 10, 900)):
            value = item.get(name, default)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ConfigError('Failover timing is outside supported bounds')
            settings[name] = value
        if settings['recovery_seconds'] < 2 * settings['interval_seconds'] + 2 * settings['timeout_seconds']:
            raise ConfigError('Failover recovery deadline must include two probe intervals and two timeouts')
        failover = Failover(url, **settings)
    publication = None
    if 'publication' in data:
        item = table(data['publication'], 'publication', set(Publication.__dataclass_fields__))
        node = next((node for node in nodes if node.id == item.get('node') and node.desired_state == 'active'), None)
        if node is None:
            raise ConfigError('Publication requires an active hosting node')
        url = text(item.get('base_url'), 'publication.base_url').rstrip('/')
        try:
            parts = urlsplit(url)
            valid = parts.scheme in ({'http', 'https'} if node.provider == 'lima' else {'https'}) and parts.hostname and not parts.username and not parts.password and not parts.query and not parts.fragment
            valid = valid and re.fullmatch(r'[a-zA-Z0-9.:-]+', parts.hostname) and re.fullmatch(r'(?:/[a-zA-Z0-9_-]+)*', parts.path)
            listener_port = http_port(parts, 'publication port')
        except ValueError:
            valid = False
        if not valid:
            raise ConfigError('Publication requires an HTTPS base URL without credentials; HTTP is limited to Lima')
        paths = {key: item.get(key) for key in ('tls_certificate', 'tls_key')}
        if parts.scheme == 'https' and any(not isinstance(value, str) or not re.fullmatch(r'/[a-zA-Z0-9_./-]+', value) or '..' in value.split('/') for value in paths.values()):
            raise ConfigError('HTTPS publication requires absolute paths to the installed TLS certificate and key')
        if any(link.node == node.id and link.port == listener_port for link in connections):
            raise ConfigError('Publication port conflicts with a VPN listener')
        ws = item.get('websocket_port')
        if ws is not None:
            port(ws, 'publication.websocket_port')
            if parts.scheme != 'https' or node.role != 'entry' or ws in {listener_port, 22, 80} or any(link.node == node.id and link.port == ws for link in connections):
                raise ConfigError('WebSocket ingress requires a separate loopback port on an HTTPS entry')
        publication = Publication(node.id, url, **paths, websocket_port=ws)
    return Network(1, project_id, tuple(nodes), tuple(connections), Policy(**values, ipv6=ipv6, direct_foreign_clients=direct, test_destinations=tuple(tests)), DNS(**groups),
                   parse_sources(data["geodata"], lab=bool(nodes) and all(node.provider == "lima" for node in nodes)) if "geodata" in data else None, tuple(checks), failover, publication)


def two_hop(data):
    table(data, 'network', {'entry', 'exit', 'ssh', 'project_id'})
    values = {}
    for role in ('entry', 'exit'):
        node = table(data.get(role), role, {'id', 'address'})
        values[role + '_id'] = identifier(node.get('id', role), role + '.id')
        try:
            address = ip_address(text(node.get('address'), role + '.address'))
            if address.version != 4:
                raise ValueError()
        except ValueError:
            raise ConfigError(f'{role}.address: expected an IPv4 address') from None
        values[role + '_ip'] = str(address)
    if values['entry_ip'] == values['exit_ip']:
        raise ConfigError('entry and exit require two different IPv4 addresses')
    values['entry_dns'] = values['entry_ip'].replace('.', '-')
    template = (Path(__file__).parent / 'assets' / 'two-hop.toml').read_text()
    for key, value in values.items():
        template = template.replace('{' + key + '}', value)
    network = tomllib.loads(template)
    if 'project_id' in data:
        network['project_id'] = data['project_id']
    ssh = table(data.get('ssh', {}), 'ssh', {'user', 'identity_file', 'known_hosts_file', 'port'})
    for node in network['nodes']:
        node['ssh'].update(ssh)
    return network


def load_network(path: Path) -> Network:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
            return parse_network(two_hop(data) if 'entry' in data or 'exit' in data else data)
    except UnicodeDecodeError:
        raise ConfigError("Network configuration must use UTF-8") from None
    except tomllib.TOMLDecodeError:
        raise ConfigError("Network configuration contains invalid TOML") from None
    except OSError:
        raise ConfigError("Cannot read the network configuration file") from None
