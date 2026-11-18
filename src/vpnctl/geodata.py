from dataclasses import dataclass, field
import re
from typing import Callable, Protocol
from urllib.parse import quote, urlsplit

from vpnctl.config import identifier, strings, table, text
from vpnctl.errors import ConfigError, VpnctlError


class GeodataError(VpnctlError):
    pass


@dataclass(frozen=True)
class Source:
    provider: str
    location: str
    artifact: str
    categories: dict[str, tuple[str, ...]]
    release: str = 'latest'
    format: str = 'xray-dat'


@dataclass(frozen=True)
class Geodata:
    geosite: Source = field(default_factory=lambda: Source('github-release', 'runetfreedom/russia-v2ray-rules-dat', 'geosite.dat',
                                                         {'russian': ('category-ru', 'ru-available-only-inside'), 'foreign': ()}))
    geoip: Source = field(default_factory=lambda: Source('github-release', 'Loyalsoldier/geoip', 'geoip.dat', {'russian': ('ru',), 'foreign': ()}))
    update_interval_seconds: int = 21600
    update_jitter_seconds: int = 300

    def references(self, kind: str, group: str) -> tuple[str, ...]:
        return tuple(f'ext:{kind}.dat:{category}' for category in getattr(self, kind).categories[group])


@dataclass(frozen=True)
class Asset:
    provider: str
    version: str
    url: str
    sha256: str
    artifact: str


class ReleaseProvider(Protocol):
    formats: frozenset[str]

    def resolve(self, source: Source, fetch_json: Callable[[str], dict]) -> Asset: ...

    def client_url(self, source: Source, asset: dict) -> str: ...


def resource_url(value: object, *, allow_http: bool = False) -> str:
    value = text(value, 'geodata URL')
    try:
        parts = urlsplit(value)
        valid = parts.scheme in ({'https', 'http'} if allow_http else {'https'}) and parts.hostname and not parts.username and not parts.password and not parts.fragment
        if parts.port is not None and not 1 <= parts.port <= 65535:
            valid = False
    except ValueError:
        valid = False
    if not valid:
        raise GeodataError('Geodata requires an HTTPS URL without credentials; HTTP is reserved for lab sources')
    return value


def resolved_asset(source: Source, version: object, url: object, checksum: object) -> Asset:
    version = text(version, 'geodata release')
    if version.lower() == 'latest':
        raise GeodataError('Geodata snapshots require a concrete release version')
    if not isinstance(checksum, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', checksum):
        raise GeodataError('Geodata release requires a SHA-256 checksum')
    return Asset(source.provider, version, resource_url(url, allow_http=source.location.startswith('http://')), checksum.lower(), source.artifact)


class GitHubRelease:
    formats = frozenset({'xray-dat'})

    def client_url(self, source: Source, asset: dict) -> str:
        if source.release == 'latest':
            return f'https://github.com/{source.location}/releases/latest/download/{quote(source.artifact, safe="")}'
        return asset['url']

    def resolve(self, source: Source, fetch_json: Callable[[str], dict]) -> Asset:
        release_path = 'latest' if source.release == 'latest' else 'tags/' + quote(source.release, safe='')
        response = fetch_json(f'https://api.github.com/repos/{source.location}/releases/{release_path}')
        try:
            version = response['tag_name']
            candidate = next(asset for asset in response['assets'] if asset['name'] == source.artifact)
            expected = f'https://github.com/{source.location}/releases/download/{quote(version, safe="")}/{quote(source.artifact, safe="")}'
            if candidate['browser_download_url'] != expected or not candidate['digest'].startswith('sha256:'):
                raise ValueError
            if source.release != 'latest' and version != source.release:
                raise ValueError
            return resolved_asset(source, version, expected, candidate['digest'][7:])
        except (KeyError, TypeError, AttributeError, StopIteration, ValueError):
            raise GeodataError('GitHub release lacks the requested version, immutable asset URL or checksum') from None


class ManifestRelease:
    formats = frozenset({'xray-dat'})

    def client_url(self, source: Source, asset: dict) -> str:
        return asset['url']

    def resolve(self, source: Source, fetch_json: Callable[[str], dict]) -> Asset:
        response = fetch_json(source.location)
        try:
            version = response['version']
            if source.release != 'latest' and version != source.release:
                raise ValueError
            candidate = response['files'][source.artifact]
            return resolved_asset(source, version, candidate['url'], candidate['sha256'])
        except (KeyError, TypeError, ValueError):
            raise GeodataError('Source manifest lacks the requested version, file URL or checksum') from None


class Providers:
    def __init__(self):
        self._providers: dict[str, ReleaseProvider] = {}

    def register(self, name: str, provider: ReleaseProvider) -> None:
        if name in self._providers:
            raise GeodataError('Geodata provider is already registered')
        self._providers[name] = provider

    def get(self, source: Source) -> ReleaseProvider:
        if source.provider not in self._providers:
            raise GeodataError('Unknown geodata release provider')
        provider = self._providers[source.provider]
        if source.format not in provider.formats:
            raise GeodataError('Geodata provider does not support this format')
        return provider


providers = Providers()
providers.register('github-release', GitHubRelease())
providers.register('manifest', ManifestRelease())


def parse_sources(raw: object, *, lab: bool) -> Geodata:
    raw = table(raw, 'geodata', {'geosite', 'geoip', 'update_interval_seconds', 'update_jitter_seconds'})
    defaults = Geodata()
    selected = {}
    for kind in ('geosite', 'geoip'):
        default = getattr(defaults, kind)
        item = table(raw.get(kind, {}), f'geodata.{kind}', {'provider', 'location', 'artifact', 'categories', 'release', 'format'})
        provider = identifier(item.get('provider', default.provider), 'geodata provider')
        location = text(item.get('location', default.location), 'geodata location')
        if provider == 'github-release' and not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', location):
            raise ConfigError('GitHub geodata location must identify owner/repository')
        if provider == 'manifest':
            resource_url(location, allow_http=lab)
        artifact = text(item.get('artifact', default.artifact), 'geodata artifact')
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', artifact):
            raise ConfigError('Geodata artifact must be a filename')
        mapping = table(item.get('categories', {}), 'geodata categories', {'russian', 'foreign'})
        categories = {}
        for group in ('russian', 'foreign'):
            categories[group] = tuple(sorted(strings(mapping.get(group, list(default.categories[group])), 'geodata category names')))
            if any(not re.fullmatch(r'[a-z0-9][a-z0-9_!-]*', category) for category in categories[group]):
                raise ConfigError('Geodata category names must contain lowercase letters, digits, hyphens, underscores or exclamation marks')
        if set(categories['russian']) & set(categories['foreign']):
            raise ConfigError('Russian and foreign geodata categories overlap')
        source = Source(provider, location, artifact, categories, text(item.get('release', 'latest'), 'geodata release'),
                        identifier(item.get('format', 'xray-dat'), 'geodata format'))
        providers.get(source)
        selected[kind] = source
    interval = raw.get('update_interval_seconds', 21600)
    if type(interval) is not int or not 60 <= interval <= 604800:
        raise ConfigError('Geodata update interval must be between 60 seconds and 7 days')
    jitter = raw.get('update_jitter_seconds', 300)
    if type(jitter) is not int or not 0 <= jitter <= 604800:
        raise ConfigError('Geodata update jitter must be between zero and 7 days')
    return Geodata(**selected, update_interval_seconds=interval, update_jitter_seconds=jitter)
