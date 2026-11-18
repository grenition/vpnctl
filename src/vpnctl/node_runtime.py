import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time


class ActivationError(Exception):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def sync(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_json(path, value):
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix='.pending-')
    try:
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        sync(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def secure(path, directory=False):
    info = path.lstat()
    valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid_type or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ActivationError('Runtime files require trusted ownership and no group or public writes')


def read_json(path):
    secure(path)
    try:
        value = json.loads(path.read_bytes())
    except (ValueError, UnicodeError):
        raise ActivationError('Invalid runtime manifest') from None
    if not isinstance(value, dict):
        raise ActivationError('Runtime manifest must be an object')
    return value


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ActivationError('Invalid release or bundle identifier')
    return value


def verify_files(directory, hashes):
    secure(directory, directory=True)
    if not isinstance(hashes, dict) or not hashes:
        raise ActivationError('Release has no file checksums')
    for name, checksum in hashes.items():
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', name):
            raise ActivationError('Invalid release filename')
        file = directory / name
        secure(file)
        with file.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != identity(checksum):
                raise ActivationError('Release file checksum mismatch')


class Service:
    def __init__(self, engine, unit):
        self.engine = str(engine)
        self.unit = unit

    def command(self, argv, *, timeout=30, environment=None):
        try:
            return subprocess.run(argv, capture_output=True, timeout=timeout, check=True, env=environment).stdout
        except (OSError, subprocess.SubprocessError):
            raise ActivationError('Node command failed') from None

    def validate(self, release, manifest, geodata):
        version = self.command([self.engine, 'version']).decode()
        if not version.startswith('Xray ' + manifest['engine_version'] + ' '):
            raise ActivationError('Installed engine does not match the release')
        environment = os.environ | {'XRAY_LOCATION_ASSET': str(geodata or release)}
        for name in ('config.json', 'check.json'):
            self.command([self.engine, 'run', '-test', '-config', str(release / name)], environment=environment)

    def restart(self):
        self.command(['systemctl', 'restart', self.unit])

    def stop(self):
        self.command(['systemctl', 'stop', self.unit])

    def healthy(self, release, manifest, geodata):
        self.command(['systemctl', 'is-active', '--quiet', self.unit])
        config = read_json(release / 'check.json')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        config['inbounds'] = [{'tag': 'health-client', 'listen': '127.0.0.1', 'port': port,
                               'protocol': 'socks', 'settings': {'udp': True}}]
        for rule in config.get('routing', {}).get('rules', []):
            if rule.get('outboundTag') == 'dns-handler' and 'inboundTag' in rule:
                rule['inboundTag'] = ['health-client']
        with tempfile.TemporaryDirectory(prefix='vpnctl-check-') as temporary:
            path = Path(temporary) / 'config.json'
            write_json(path, config)
            environment = os.environ | {'XRAY_LOCATION_ASSET': str(geodata or release)}
            process = subprocess.Popen([self.engine, 'run', '-config', str(path)], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, env=environment)
            try:
                deadline = time.monotonic() + 10
                while True:
                    try:
                        socket.create_connection(('127.0.0.1', port), timeout=.2).close()
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise ActivationError('Health client did not start') from None
                        time.sleep(.1)
                for check in manifest['health']:
                    result = self.command(['curl', '--fail', '--silent', '--max-time', '15', '--noproxy', '',
                                           '--proxy', f'socks5h://127.0.0.1:{port}', check['url']], timeout=20)
                    try:
                        body = json.loads(result)
                        if not isinstance(body, dict) or any(body.get(key) != value for key, value in check['expect'].items()):
                            raise ValueError
                    except (ValueError, UnicodeError):
                        raise ActivationError('Health path returned an unexpected response') from None
            finally:
                process.terminate()
                process.wait(timeout=10)


class Runtime:
    def __init__(self, root, data, service):
        self.root = Path(root).absolute()
        self.data = Path(data).absolute()
        self.service = service
        self._locked = False

    @contextmanager
    def lock(self):
        secure(self.root, directory=True)
        descriptor = os.open(self.root / '.activation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        acquired = False
        try:
            secure(self.root / '.activation.lock')
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ActivationError('Another node operation holds the activation lock') from None
            acquired = True
            self._locked = True
            yield
        finally:
            if acquired:
                self._locked = False
            os.close(descriptor)

    def release(self, release_id, bundle_id, candidate=None):
        release = candidate or self.root / 'releases' / identity(release_id)
        secure(self.root / 'releases', directory=True)
        manifest = read_json(release / 'manifest.json')
        if digest(manifest) != release_id or manifest.get('schema_version') != 1:
            raise ActivationError('Release manifest does not match its identity')
        hashes = manifest.get('files', {})
        required = {'config.json', 'check.json'} | ({'update.json'} if manifest.get('geodata_updates') else set())
        if set(hashes) != required or not manifest.get('health'):
            raise ActivationError('Release requires configuration and path checks')
        verify_files(release, hashes)
        for check in manifest['health']:
            if not isinstance(check, dict) or not isinstance(check.get('expect'), dict) or not check['expect'] or not isinstance(check.get('url'), str) or not check['url'].startswith(('http://', 'https://')):
                raise ActivationError('Invalid release health check')
        geodata = None
        if bundle_id is not None:
            geodata = self.data / 'geodata' / identity(bundle_id)
            secure(self.data, directory=True)
            secure(self.data / 'geodata', directory=True)
            bundle = read_json(geodata / 'manifest.json')
            contents = {key: value for key, value in bundle.items() if key != 'bundle_id'}
            if bundle.get('bundle_id') != bundle_id or digest(contents) != bundle_id or bundle.get('policy_revision') != manifest.get('policy_revision'):
                raise ActivationError('Geodata bundle is incompatible with the release')
            if set(bundle.get('files', {})) != {'geosite', 'geoip'}:
                raise ActivationError('Geodata bundle must contain both files')
            verify_files(geodata, {kind + '.dat': value['sha256'] for kind, value in bundle['files'].items()})
        elif manifest.get('geodata_required'):
            raise ActivationError('Release requires a geodata bundle')
        self.service.validate(release, manifest, geodata)
        return release, manifest, geodata

    def current(self):
        path = self.root / 'current'
        if not path.is_symlink():
            if path.exists():
                raise ActivationError('Current release pointer must be a symlink')
            return None
        target = Path(os.readlink(path))
        if target.parent != Path('activations'):
            raise ActivationError('Current pointer is outside saved activations')
        identity(target.name)
        pair = read_json(self.root / target / 'pair.json')
        if digest(pair) != target.name or set(pair) != {'release_id', 'bundle_id'}:
            raise ActivationError('Invalid active pair')
        return pair

    def point(self, pair):
        current = self.root / 'current'
        if pair is None:
            current.unlink(missing_ok=True)
        else:
            temporary = self.root / '.current-next'
            temporary.unlink(missing_ok=True)
            temporary.symlink_to(Path('activations') / digest(pair))
            os.replace(temporary, current)
        sync(self.root)

    def save_pair(self, pair, release, geodata):
        directory = self.root / 'activations'
        directory.mkdir(mode=0o755, exist_ok=True)
        secure(directory, directory=True)
        destination = directory / digest(pair)
        if destination.exists():
            if read_json(destination / 'pair.json') != pair or (destination / 'config.json').resolve() != (release / 'config.json').resolve():
                raise ActivationError('Saved activation was modified')
            if geodata and (destination / 'geodata').resolve() != geodata.resolve():
                raise ActivationError('Saved geodata pointer was modified')
            return
        with tempfile.TemporaryDirectory(prefix='.candidate-', dir=directory) as temporary:
            path = Path(temporary)
            path.chmod(0o755)
            (path / 'config.json').symlink_to(release / 'config.json')
            if geodata:
                (path / 'geodata').symlink_to(geodata)
            write_json(path / 'pair.json', pair)
            path.rename(destination)
            sync(directory)

    def restore(self, pair):
        if pair:
            release, manifest, geodata = self.release(**pair)
            self.point(pair)
            self.service.restart()
            self.service.healthy(release, manifest, geodata)
        else:
            self.point(None)
            self.service.stop()

    def recover(self):
        if not self._locked:
            raise ActivationError('Recovery requires the shared node lock')
        journal = self.root / 'transaction.json'
        if journal.exists():
            previous = read_json(journal)['previous']
            self.restore(previous)
            journal.unlink()
            sync(self.root)

    def activate(self, release_id, bundle_id=None, candidate=None):
        with self.lock():
            return self.activate_locked(release_id, bundle_id, candidate)

    def activate_locked(self, release_id, bundle_id=None, candidate=None):
        if not self._locked:
            raise ActivationError('Activation requires the shared node lock')
        self.recover()
        journal = self.root / 'transaction.json'
        previous = self.current()
        pair = {'release_id': release_id, 'bundle_id': bundle_id}
        if candidate is not None:
            candidate = Path(candidate).absolute()
            if candidate.parent != self.root / 'staging':
                raise ActivationError('Candidate must reside in the node staging directory')
            secure(candidate.parent, directory=True)
            self.release(**pair, candidate=candidate)
            destination = self.root / 'releases' / identity(release_id)
            if not destination.exists():
                candidate.rename(destination)
                sync(destination.parent)
        release, manifest, geodata = self.release(**pair)
        if pair == previous:
            try:
                self.service.healthy(release, manifest, geodata)
                return {'success': True, 'changed': False, **pair}
            except ActivationError:
                pass
        self.save_pair(pair, release, geodata)
        write_json(journal, {'previous': previous, 'candidate': pair})
        try:
            self.point(pair)
            self.service.restart()
            self.service.healthy(release, manifest, geodata)
        except (ActivationError, OSError, ValueError, KeyError, TypeError):
            restored = False
            try:
                self.restore(previous)
                restored = True
            except (ActivationError, OSError, ValueError, KeyError, TypeError):
                pass
            result = {'success': False, 'changed': True, 'rollback_succeeded': restored, 'active': self.current()}
            write_json(self.root / 'status.json', result)
            if restored:
                journal.unlink()
                sync(self.root)
            return result
        result = {'success': True, 'changed': True, **pair}
        write_json(self.root / 'status.json', result)
        journal.unlink()
        sync(self.root)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, default=Path('/etc/vpnctl'))
    parser.add_argument('--data', type=Path, default=Path('/var/lib/vpnctl'))
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--unit', default='vpnctl-xray')
    parser.add_argument('release_id')
    parser.add_argument('--bundle-id')
    parser.add_argument('--candidate', type=Path)
    args = parser.parse_args(argv)
    try:
        result = Runtime(args.root, args.data, Service(args.engine, args.unit)).activate(args.release_id, args.bundle_id, args.candidate)
    except (ActivationError, OSError, KeyError, TypeError, ValueError):
        result = {'success': False, 'error': 'Node activation failed; inspect the saved node transaction'}
    print(json.dumps(result, sort_keys=True))
    return 0 if result['success'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
