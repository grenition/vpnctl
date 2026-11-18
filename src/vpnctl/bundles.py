from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import tempfile
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from vpnctl.geodat import catalog, validate_policy
from vpnctl.geodata import GeodataError, providers, resource_url
from vpnctl.state import atomic_json, check_private, private_directory, read_private_json, sync_directory


MAX_FILE_SIZE = 128 * 1024 * 1024


class SafeRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        resource_url(url, allow_http=request.full_url.startswith('http://'))
        return super().redirect_request(request, response, code, message, headers, url)


def retrieve(url: str, stream, limit: int) -> None:
    resource_url(url, allow_http=url.startswith('http://'))
    try:
        request = Request(url, headers={'User-Agent': 'vpnctl/0.1', 'Accept': 'application/octet-stream'})
        with build_opener(SafeRedirect()).open(request, timeout=30) as response:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise GeodataError('Geodata response exceeds its size limit')
                stream.write(chunk)
    except (OSError, URLError, ValueError):
        raise GeodataError('Could not retrieve geodata from the configured source') from None


def fetch_json(url: str) -> dict:
    from io import BytesIO

    stream = BytesIO()
    retrieve(url, stream, 4 * 1024 * 1024)
    try:
        value = json.loads(stream.getvalue())
    except (ValueError, UnicodeError):
        raise GeodataError('Geodata source returned invalid JSON') from None
    if not isinstance(value, dict):
        raise GeodataError('Geodata source requires a JSON object')
    return value


def digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


@dataclass(frozen=True)
class Bundle:
    path: Path
    manifest: dict


def verify_bundle(path: Path, expected: dict) -> None:
    check_private(path, directory=True)
    if read_private_json(path / 'manifest.json') != expected:
        raise GeodataError('Stored geodata manifest does not match its bundle')
    for kind, item in expected['files'].items():
        file = path / (kind + '.dat')
        check_private(file)
        with file.open('rb') as stream:
            if file.stat().st_size > MAX_FILE_SIZE or hashlib.file_digest(stream, 'sha256').hexdigest() != item['sha256']:
                raise GeodataError('Stored geodata file failed checksum verification')


def resolve_assets(network, metadata=fetch_json):
    if network.geodata is None:
        raise GeodataError('Geodata sources are not configured')
    assets = {kind: providers.get(source).resolve(source, metadata)
              for kind in ('geosite', 'geoip') for source in (getattr(network.geodata, kind),)}
    files = {kind: asdict(asset) | {'format': getattr(network.geodata, kind).format,
                                  'categories': {key: list(value) for key, value in getattr(network.geodata, kind).categories.items()}}
             for kind, asset in assets.items()}
    manifest = {'schema_version': 1, 'files': files, 'policy_revision': digest(asdict(network.policy))}
    manifest['bundle_id'] = digest(manifest)
    return assets, manifest


def prepare_bundle(network, directory: Path, validate, *, metadata=fetch_json, download=retrieve, resolved=None) -> Bundle:
    assets, manifest = resolved if resolved is not None else resolve_assets(network, metadata)
    private_directory(directory)
    destination = directory / manifest['bundle_id']
    if destination.exists():
        verify_bundle(destination, manifest)
        validate(destination)
        return Bundle(destination, manifest)
    with tempfile.TemporaryDirectory(prefix='.candidate-', dir=directory) as temporary:
        candidate = Path(temporary)
        catalogs = {}
        for kind, asset in assets.items():
            path = candidate / (kind + '.dat')
            with path.open('xb') as stream:
                path.chmod(0o600)
                download(asset.url, stream, MAX_FILE_SIZE)
                stream.flush()
                os.fsync(stream.fileno())
            with path.open('rb') as stream:
                if path.stat().st_size > MAX_FILE_SIZE or hashlib.file_digest(stream, 'sha256').hexdigest() != asset.sha256:
                    raise GeodataError('Downloaded geodata file failed checksum verification')
            catalogs[kind] = catalog(kind, path.read_bytes())
        validate_policy(catalogs, network)
        validate(candidate)
        atomic_json(candidate / 'manifest.json', manifest)
        try:
            candidate.rename(destination)
        except OSError:
            if not destination.exists():
                raise
            verify_bundle(destination, manifest)
        sync_directory(directory)
    return Bundle(destination, manifest)
