from copy import deepcopy
from dataclasses import dataclass

from vpnctl.adapters import CompatibilityError
from vpnctl.network import Failover


@dataclass(frozen=True)
class PathGroup:
    target: str | None
    outbounds: tuple[dict, ...]
    rules: tuple[dict, ...] = ()
    balancers: tuple[dict, ...] = ()
    observer: dict | None = None


def path_group(outbounds: tuple[dict, ...], settings: Failover | None) -> PathGroup:
    if len(outbounds) < 2:
        return PathGroup(outbounds[0]['tag'] if outbounds else None, outbounds)
    if settings is None:
        raise CompatibilityError('Multiple paths require a configured failover probe and deadline')
    candidates = deepcopy(list(outbounds))
    for outbound in candidates:
        outbound['tag'] = 'candidate:' + outbound['tag'] + ':'
    bridge = {'tag': 'foreign-group', 'protocol': 'loopback', 'settings': {'inboundTag': 'balance-foreign'}}
    rule = {'type': 'field', 'inboundTag': ['balance-foreign'], 'network': 'tcp,udp', 'balancerTag': 'available-foreign'}
    balancer = {'tag': 'available-foreign', 'selector': ['candidate:'], 'fallbackTag': 'block', 'strategy': {'type': 'leastPing'}}
    observer = {'subjectSelector': ['candidate:'], 'pingConfig': {
        'destination': settings.probe_url, 'connectivity': '', 'interval': f'{settings.interval_seconds}s',
        'timeout': f'{settings.timeout_seconds}s', 'sampling': 1, 'httpMethod': 'GET',
    }}
    return PathGroup('foreign-group', tuple(candidates + [bridge]), (rule,), (balancer,), observer)


def install_group(config: dict, group: PathGroup) -> None:
    if group.balancers:
        config['routing']['balancers'] = list(group.balancers)
        config['burstObservatory'] = group.observer
