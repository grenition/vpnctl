import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import time
from urllib.parse import urlsplit

if __package__:
    from .node_runtime import ActivationError, digest, identity, read_json, secure, sync, verify_files, write_json
else:
    from node_runtime import ActivationError, digest, identity, read_json, secure, sync, verify_files, write_json


def check_response(status, headers, body, expected):
    if status != 200 or hashlib.sha256(body).hexdigest() != expected['sha256']:
        raise ActivationError('Published profile body did not match its release')
    actual = {key.lower(): value for key, value in headers.items()}
    if any(actual.get(key.lower()) != value for key, value in expected['headers'].items()):
        raise ActivationError('Published profile is missing required HTTP metadata')


class WebService:
    def __init__(self, unit='vpnctl-publication'):
        self.unit = unit

    def command(self, argv):
        try:
            subprocess.run(argv, capture_output=True, check=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            raise ActivationError('Publication service command failed') from None

    def validate(self, directory):
        self.command(['/usr/sbin/nginx', '-t', '-c', str(directory / 'nginx.conf')])

    def reload(self):
        self.command(['systemctl', 'reload-or-restart', self.unit])

    def stop(self):
        self.command(['systemctl', 'stop', self.unit])

    def healthy(self, manifest):
        url = urlsplit(manifest['descriptor']['hosting']['base_url'])
        port = url.port or (443 if url.scheme == 'https' else 80)
        for credential, expected in manifest['descriptor']['profiles'].items():
            deadline = time.monotonic() + 10
            while True:
                connection = http.client.HTTPConnection(url.hostname, port, timeout=2)
                try:
                    connection.sock = socket.create_connection(('127.0.0.1', port), timeout=2)
                    if url.scheme == 'https':
                        connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=url.hostname)
                    connection.request('GET', url.path + '/' + credential + '.json')
                    response = connection.getresponse()
                    body = response.read(4 * 1024 * 1024 + 1)
                    check_response(response.status, dict(response.getheaders()), body, expected)
                    break
                except (OSError, ActivationError, http.client.HTTPException):
                    if time.monotonic() >= deadline:
                        raise ActivationError('Publication did not become healthy before its deadline') from None
                    time.sleep(.1)
                finally:
                    connection.close()


class Publisher:
    def __init__(self, root, service):
        self.root = Path(root).absolute()
        self.service = service

    @contextmanager
    def lock(self):
        secure(self.root, directory=True)
        descriptor = os.open(self.root / '.publication.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            secure(self.root / '.publication.lock')
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ActivationError('Another publication operation holds the lock') from None
            yield
        finally:
            os.close(descriptor)

    def current(self):
        path = self.root / 'current'
        if not path.is_symlink():
            if path.exists():
                raise ActivationError('Publication pointer must be a symlink')
            return None
        target = Path(os.readlink(path))
        if target.parent != Path('releases'):
            raise ActivationError('Publication pointer escaped its release directory')
        return identity(target.name)

    def release(self, release_id, candidate=None):
        directory = candidate or self.root / 'releases' / identity(release_id)
        manifest = read_json(directory / 'manifest.json')
        if manifest.get('schema_version') != 1 or digest(manifest.get('descriptor')) != release_id:
            raise ActivationError('Publication manifest identity changed')
        profiles = manifest['descriptor']['profiles']
        if not profiles or set(manifest['files']) != {'nginx.conf', *(key + '.json' for key in profiles)}:
            raise ActivationError('Publication files do not match their profile manifest')
        verify_files(directory, manifest['files'])
        for credential, item in profiles.items():
            if manifest['files'][credential + '.json'] != item['sha256'] or 'routing' not in item['headers']:
                raise ActivationError('Publication metadata is incomplete')
        self.service.validate(directory)
        return manifest

    def point(self, release_id):
        temporary = self.root / '.current-next'
        temporary.unlink(missing_ok=True)
        if release_id is None:
            (self.root / 'current').unlink(missing_ok=True)
        else:
            temporary.symlink_to(Path('releases') / identity(release_id))
            os.replace(temporary, self.root / 'current')
        sync(self.root)

    def restore(self, previous):
        if previous:
            manifest = self.release(previous)
            self.point(previous)
            self.service.reload()
            self.service.healthy(manifest)
        else:
            self.point(None)
            self.service.stop()

    def activate(self, release_id, candidate=None):
        identity(release_id)
        with self.lock():
            journal = self.root / 'transaction.json'
            if journal.exists():
                self.restore(read_json(journal)['previous'])
                journal.unlink()
                sync(self.root)
            previous = self.current()
            if candidate is not None:
                candidate = Path(candidate).absolute()
                if candidate.parent != self.root / 'staging':
                    raise ActivationError('Publication candidate must reside in staging')
                self.release(release_id, candidate)
                destination = self.root / 'releases' / release_id
                if not destination.exists():
                    candidate.rename(destination)
                    sync(destination.parent)
            manifest = self.release(release_id)
            if previous == release_id:
                self.service.healthy(manifest)
                return {'success': True, 'changed': False, 'release_id': release_id}
            write_json(journal, {'previous': previous, 'candidate': release_id})
            try:
                self.point(release_id)
                self.service.reload()
                self.service.healthy(manifest)
            except (ActivationError, OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                restored = False
                try:
                    self.restore(previous)
                    restored = True
                except (ActivationError, OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                    pass
                result = {'success': False, 'changed': True, 'rollback_succeeded': restored}
                write_json(self.root / 'status.json', result)
                if restored:
                    journal.unlink()
                    sync(self.root)
                return result
            result = {'success': True, 'changed': True, 'release_id': release_id}
            write_json(self.root / 'status.json', result)
            journal.unlink()
            sync(self.root)
            return result


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('release_id')
    args = parser.parse_args(argv)
    try:
        result = Publisher(args.root, WebService()).activate(args.release_id, args.candidate)
    except (ActivationError, OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        result = {'success': False, 'error': 'Publication validation or activation failed'}
    print(json.dumps(result, sort_keys=True))
    return 0 if result['success'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
