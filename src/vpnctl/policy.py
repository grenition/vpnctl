from dataclasses import dataclass
import re

from vpnctl.adapters import CompatibilityError
from vpnctl.network import Network


INTERNAL_NETWORKS = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)


def domain_rule(value: str) -> str:
    kind, separator, name = value.partition(":")
    if not separator:
        kind, name = "domain", value
    if kind not in ("full", "domain"):
        raise CompatibilityError("Domain policies support exact names and domain suffixes")
    try:
        name = name.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise CompatibilityError("Domain policy contains an invalid name") from None
    if len(name) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")):
        raise CompatibilityError("Domain policy contains an invalid name")
    return f"{kind}:{name}"


def domain_groups(network: Network) -> tuple[list[str], list[str]]:
    russian = sorted({domain_rule(item) for item in network.policy.russian_domains})
    foreign = sorted({domain_rule(item) for item in network.policy.foreign_domains})
    for local in russian:
        local_kind, local_name = local.split(":", 1)
        for remote in foreign:
            remote_kind, remote_name = remote.split(":", 1)
            if (local_name == remote_name or
                    local_kind == "domain" and remote_name.endswith("." + local_name) or
                    remote_kind == "domain" and local_name.endswith("." + remote_name)):
                raise CompatibilityError("Russian and foreign domain policies overlap")
    if network.geodata:
        russian.extend(network.geodata.references('geosite', 'russian'))
        foreign.extend(network.geodata.references('geosite', 'foreign'))
    return russian, foreign


def ip_groups(network: Network) -> tuple[list[str], list[str]]:
    groups = []
    for group in ('russian', 'foreign'):
        addresses = list(getattr(network.policy, group + '_ips'))
        if network.geodata:
            addresses.extend(network.geodata.references('geoip', group))
        groups.append(addresses)
    return tuple(groups)


@dataclass(frozen=True)
class CompiledPolicy:
    routing: dict
    outbounds: tuple[dict, ...]


def compile_policy(network: Network, role: str, *, foreign_tag: str | None, own_addresses: tuple[str, ...] = (), service_rules: tuple[dict, ...] = ()) -> CompiledPolicy:
    if role not in ("client", "entry", "exit"):
        raise CompatibilityError("Unsupported routing role")
    russian, foreign = domain_groups(network)
    russian_ips, foreign_ips = ip_groups(network)
    if network.policy.default_route == "foreign":
        foreign = ["regexp:.+"]
        foreign_ips = ["0.0.0.0/0"] if network.policy.ipv6 == "block" else ["0.0.0.0/0", "::/0"]
    local_route = "block" if role == "exit" else "direct"
    foreign_route = "direct" if role == "exit" else foreign_tag or "block"
    rules = list(service_rules)
    if network.policy.ipv6 == "block":
        rules.append({"type": "field", "ip": ["::/0"], "outboundTag": "block"})
    for destination in network.policy.test_destinations:
        if not network.nodes or any(node.provider != "lima" for node in network.nodes):
            raise CompatibilityError("Test destination exceptions require Lima nodes")
        rules.append({"type": "field", "ip": [destination.address], "port": str(destination.port),
                      "network": "tcp,udp", "outboundTag": local_route if destination.route == "russian" else foreign_route})
    rules.append({"type": "field", "ip": list(INTERNAL_NETWORKS + own_addresses), "outboundTag": "block"})
    if russian_ips:
        rules.append({"type": "field", "ip": russian_ips, "outboundTag": local_route})
    outbounds = []
    for group, domains, target in (("russian", russian, local_route), ("foreign", foreign, foreign_route)):
        if not domains:
            continue
        resolved = f"resolved-{group}"
        if role != "exit":
            outbounds.append({"tag": f"resolve-{group}", "protocol": "loopback", "targetStrategy": "ForceIPv4" if network.policy.ipv6 == "block" else "ForceIP",
                              "settings": {"inboundTag": resolved}})
            rules.append({"type": "field", "inboundTag": [resolved], "network": "tcp,udp", "outboundTag": target})
        rules.append({"type": "field", "domain": domains, "outboundTag": "block" if role == "exit" else f"resolve-{group}"})
    if foreign_ips:
        rules.append({"type": "field", "ip": foreign_ips, "outboundTag": foreign_route})
    rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "block"})
    return CompiledPolicy({"domainStrategy": "AsIs", "rules": rules}, tuple(outbounds))
