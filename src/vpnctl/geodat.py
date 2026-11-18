from ipaddress import ip_address, ip_network
import re

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import DecodeError

from vpnctl.geodata import GeodataError


def message_types():
    # Wire fields from Xray v26.11.9 common/geodata/geodat.proto.
    schema = descriptor_pb2.FileDescriptorProto(name='vpnctl-geodata.proto', package='vpnctl.geodata', syntax='proto3')
    fields = {
        'Domain': [('type', 1, 'uint32', False), ('value', 2, 'string', False)],
        'GeoSite': [('code', 1, 'string', False), ('domain', 2, 'Domain', True)],
        'GeoSiteList': [('entry', 1, 'GeoSite', True)],
        'CIDR': [('ip', 1, 'bytes', False), ('prefix', 2, 'uint32', False)],
        'GeoIP': [('code', 1, 'string', False), ('cidr', 2, 'CIDR', True), ('reverse_match', 3, 'bool', False)],
        'GeoIPList': [('entry', 1, 'GeoIP', True)],
    }
    scalar = {'uint32': 13, 'string': 9, 'bytes': 12, 'bool': 8}
    for name, definitions in fields.items():
        message = schema.message_type.add(name=name)
        for field, number, kind, repeated in definitions:
            item = message.field.add(name=field, number=number, type=scalar.get(kind, 11), label=3 if repeated else 1)
            if kind not in scalar:
                item.type_name = '.vpnctl.geodata.' + kind
    pool = descriptor_pool.DescriptorPool()
    pool.Add(schema)
    return {kind: message_factory.GetMessageClass(pool.FindMessageTypeByName('vpnctl.geodata.' + name))
            for kind, name in (('geosite', 'GeoSiteList'), ('geoip', 'GeoIPList'))}


MESSAGES = message_types()


def catalog(kind: str, data: bytes) -> dict:
    message = MESSAGES[kind]()
    try:
        message.ParseFromString(data)
    except DecodeError:
        raise GeodataError('Invalid geodata protobuf file') from None
    result = {}
    for entry in message.entry:
        name = entry.code.lower()
        if not re.fullmatch(r'[a-z0-9][a-z0-9_!-]*', name) or name in result:
            raise GeodataError('Invalid or duplicate geodata category')
        result[name] = entry
    if not result:
        raise GeodataError('Geodata file contains no categories')
    return result


def selected(catalogs: dict, sources, kind: str, group: str) -> tuple:
    result = []
    for name in getattr(sources, kind).categories[group]:
        if name not in catalogs[kind]:
            raise GeodataError('Required geodata category is missing')
        entry = catalogs[kind][name]
        if kind == 'geosite':
            for domain in entry.domain:
                if domain.type not in (0, 1, 2, 3) or not domain.value:
                    raise GeodataError('Invalid geosite domain rule')
                result.append((domain.type, domain.value.lower() if domain.type != 1 else domain.value))
        else:
            if entry.reverse_match:
                raise GeodataError('Inverted GeoIP categories cannot define destination allowlists')
            for cidr in entry.cidr:
                try:
                    result.append(ip_network((ip_address(cidr.ip), cidr.prefix), strict=True))
                except ValueError:
                    raise GeodataError('Invalid GeoIP subnet') from None
    return tuple(result)


def domain_overlap(left: tuple, right: tuple) -> bool:
    left_type, left_name = left
    right_type, right_name = right
    if left == right:
        return True
    if left_type in (2, 3) and right_type in (2, 3):
        return (left_name == right_name or left_type == 2 and right_name.endswith('.' + left_name)
                or right_type == 2 and left_name.endswith('.' + right_name))
    # A suffix or pattern can hide an overlap; require disjoint exact names in the opposite group.
    if right_type != 3:
        if left_type == 3:
            return domain_overlap(right, left)
        return True
    if left_type == 0:
        return left_name in right_name
    if left_type == 1:
        try:
            return bool(re.search(left_name, right_name))
        except re.error:
            raise GeodataError('Invalid geosite regular expression') from None
    return False


def conflicting_domains(left: list, right: list) -> bool:
    exact = {value for kind, value in left if kind == 3}
    suffixes = {value for kind, value in left if kind == 2}
    ancestors = set()
    for value in exact | suffixes:
        labels = value.split('.')
        ancestors.update('.'.join(labels[index:]) for index in range(len(labels)))
    for kind, value in right:
        if kind not in (2, 3):
            continue
        labels = value.split('.')
        if (value in exact or any('.'.join(labels[index:]) in suffixes for index in range(len(labels)))
                or kind == 2 and value in ancestors):
            return True
    for first, second in ((left, right), (right, left)):
        for pattern in (item for item in first if item[0] in (0, 1)):
            if any(domain_overlap(pattern, item) for item in second):
                return True
    return False


def validate_policy(catalogs: dict, network) -> None:
    from vpnctl.policy import domain_rule

    groups = []
    for group in ('russian', 'foreign'):
        domains = list(selected(catalogs, network.geodata, 'geosite', group))
        for value in getattr(network.policy, group + '_domains'):
            kind, name = domain_rule(value).split(':', 1)
            domains.append((2 if kind == 'domain' else 3, name))
        selected(catalogs, network.geodata, 'geoip', group)
        groups.append(domains)
    if conflicting_domains(*groups):
        raise GeodataError('Russian and foreign domain sets overlap or cannot be proven disjoint')
