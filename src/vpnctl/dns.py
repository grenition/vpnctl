from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

from vpnctl.network import Network
from vpnctl.policy import domain_groups


@dataclass(frozen=True)
class CompiledDNS:
    config: dict
    outbounds: tuple[dict, ...]
    rules: tuple[dict, ...]
    handler: dict


def compile_dns(network: Network, role: str, *, foreign_tag: str | None, inbound_tags: tuple[str, ...] = ()) -> CompiledDNS:
    groups = domain_groups(network)
    default_foreign = network.policy.default_route == 'foreign'
    rules = [{'type': 'field', 'inboundTag': ['dns-deny'], 'network': 'tcp,udp', 'outboundTag': 'block'}]
    outbounds = []
    # Xray selects the first server for unmatched names even with disableFallback.
    servers = [{'address': 'https://invalid.invalid/dns-query', 'tag': 'dns-deny', 'skipFallback': True,
                'timeoutMs': 100, 'finalQuery': True}]
    foreign_route = 'direct' if role == 'exit' else foreign_tag or 'block'
    for group, domains in zip(('russian', 'foreign'), groups):
        fallback = default_foreign and group == 'foreign'
        if not domains and not fallback:
            continue
        for index, resolver in enumerate(getattr(network.dns, group)):
            endpoint = urlsplit(resolver.url)
            port = endpoint.port or 443
            try:
                destination = {'ip': [str(ip_address(endpoint.hostname))]}
            except ValueError:
                destination = {'domain': ['full:' + endpoint.hostname]}
            for address_index, address in enumerate(resolver.bootstrap):
                tag = f'dns-{group}-{index}-{address_index}'
                outbound = f'doh-{group}-{index}-{address_index}'
                route = 'direct' if group == 'russian' else foreign_route
                servers.append({'address': resolver.url, 'domains': domains, 'skipFallback': not fallback, 'tag': tag,
                                'timeoutMs': resolver.timeout_ms, 'queryStrategy': 'UseIPv4' if network.policy.ipv6 == 'block' else 'UseIP'})
                rules.append({'type': 'field', 'inboundTag': [tag], **destination,
                              'port': str(port), 'network': 'tcp', 'outboundTag': outbound if route != 'block' else 'block'})
                if route != 'block':
                    redirect = f'[{address}]:{port}' if ip_address(address).version == 6 else f'{address}:{port}'
                    item = {'tag': outbound, 'protocol': 'freedom', 'settings': {'redirect': redirect}}
                    if route != 'direct':
                        item['streamSettings'] = {'sockopt': {'dialerProxy': route}}
                    outbounds.append(item)
                if group == 'foreign' and inbound_tags:
                    rules.append({'type': 'field', 'inboundTag': list(inbound_tags), 'ip': [address], 'port': str(port),
                                  'network': 'tcp', 'outboundTag': foreign_route})
    handler_rules = []
    if default_foreign or groups[0] or groups[1]:
        domains = ['regexp:.+'] if default_foreign else groups[0] + groups[1]
        handler_rules.append({'action': 'hijack', 'qType': '1' if network.policy.ipv6 == 'block' else '1,28',
                              'domain': domains})
        if network.policy.ipv6 == 'block':
            handler_rules.append({'action': 'return', 'qType': '28', 'domain': domains, 'rCode': 0})
    handler_rules.append({'action': 'return', 'rCode': 5})
    return CompiledDNS({'servers': servers, 'disableFallback': not default_foreign, 'disableFallbackIfMatch': True,
                        'useSystemHosts': False, 'serveStale': False, 'queryStrategy': 'UseIPv4' if network.policy.ipv6 == 'block' else 'UseIP'},
                       tuple(outbounds), tuple(rules), {'rules': handler_rules})
