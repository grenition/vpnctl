from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from vpnctl.errors import VpnctlError

MODULES = Path(__file__).resolve().parent
PLAYBOOKS = MODULES / 'playbooks'
ENGINE_ARCHIVES = {
    ('Darwin', 'arm64'): ('Xray-macos-arm64-v8a.zip', '233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26'),
    ('Linux', 'x86_64'): ('Xray-linux-64.zip', 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'),
    ('Linux', 'aarch64'): ('Xray-linux-arm64-v8a.zip', '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be'),
}


def cache_home():
    return Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache')) / 'vpnctl'


def galaxy_directory():
    requirements = (PLAYBOOKS / 'requirements.yml').read_bytes()
    return cache_home() / ('ansible-' + hashlib.sha256(requirements).hexdigest()[:16])


@contextmanager
def cache_lock():
    root = cache_home()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (root / '.install.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def ensure_galaxy():
    directory = galaxy_directory()
    with cache_lock():
        if (directory / 'ready').is_file():
            return
        with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
            stage = Path(tmp) / 'dependencies'
            for kind in ('role', 'collection'):
                dest = stage / (kind + 's')
                dest.mkdir(parents=True)
                search_path = 'ANSIBLE_COLLECTIONS_PATH' if kind == 'collection' else 'ANSIBLE_ROLES_PATH'
                subprocess.run([str(Path(sys.executable).parent / 'ansible-galaxy'), kind, 'install', '-r',
                                str(PLAYBOOKS / 'requirements.yml'), '-p', str(dest)],
                               env=os.environ | {search_path: str(dest)}, stdout=sys.stderr, check=True)
            (stage / 'ready').touch()
            stage.rename(directory)


def ensure_engine(directory):
    from vpnctl.xray import ENGINE_VERSION

    engine = directory / 'tools' / 'xray'
    if engine.exists():
        return engine
    from urllib.request import urlopen
    platform_key = (platform.system(), platform.machine())
    if platform_key not in ENGINE_ARCHIVES:
        raise VpnctlError(f'Install Xray {ENGINE_VERSION} for this controller at {engine}')
    name, checksum = ENGINE_ARCHIVES[platform_key]
    engine.parent.mkdir(exist_ok=True, mode=0o700)
    with cache_lock(), tempfile.TemporaryDirectory(dir=engine.parent) as tmp:
        if engine.exists():
            return engine
        archive = Path(tmp) / 'engine.zip'
        with urlopen(f'https://github.com/XTLS/Xray-core/releases/download/v{ENGINE_VERSION}/{name}', timeout=45) as source, archive.open('wb') as out:
            shutil.copyfileobj(source, out)
        with archive.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != checksum:
                raise VpnctlError('Xray archive checksum mismatch')
        candidate = Path(tmp) / 'xray'
        with ZipFile(archive) as zipped, zipped.open('xray') as src, candidate.open('xb') as out:
            shutil.copyfileobj(src, out)
        candidate.chmod(0o700)
        candidate.replace(engine)
    return engine
