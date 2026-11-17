from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

from vpnctl.errors import VpnctlError
from vpnctl.network import identifier


class StateError(VpnctlError):
    pass


def check_private(path: Path, directory: bool = False) -> None:
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise StateError("State requires owner-only regular files and directories (0600/0700)")


def private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    check_private(path, directory=True)


def sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_json(path: Path, value: dict) -> None:
    check_private(path.parent, directory=True)
    payload = json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"
    descriptor, temporary = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def read_private_json(path: Path) -> dict:
    check_private(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as stream:
        try:
            result = json.load(stream)
        except (ValueError, UnicodeError):
            raise StateError("State contains invalid JSON; restore a protected backup") from None
    if not isinstance(result, dict):
        raise StateError("State must contain a JSON object")
    return result


class StateStore:
    def __init__(self, directory: Path, project_id: str):
        self.directory = directory
        self.project_id = identifier(project_id, "state.project_id")
        self.path = directory / "state.json"
        self._locked = False

    @contextmanager
    def lock(self, *, initialize: bool = False):
        if self._locked:
            raise StateError("State lock is already held")
        if initialize:
            private_directory(self.directory)
        else:
            self.read()
        lock_path = self.directory / ".lock"
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            check_private(lock_path)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StateError("Another writer holds the state lock") from None
            self._locked = True
            yield self
        finally:
            self._locked = False
            os.close(descriptor)

    def initialize(self) -> dict:
        with self.lock(initialize=True):
            marker = self.directory / "initialized.json"
            if marker.exists() or self.path.exists():
                raise StateError("State was already initialized; restore its backup if missing")
            if set(self.directory.iterdir()) - {self.directory / ".lock"}:
                raise StateError("Initialize requires an empty state directory")
            atomic_json(marker, {"schema_version": 1, "project_id": self.project_id})
            value = {
                "schema_version": 1,
                "project_id": self.project_id,
                "access": {},
                "service_secrets": {},
                "nodes": {},
                "resources": {},
                "operations": {},
            }
            self.save(value)
            return value

    def validate(self, value: dict) -> None:
        if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
            raise StateError("Unsupported state schema; supported version is 1")
        if value.get("project_id") != self.project_id:
            raise StateError("State belongs to a different project")
        for key in ("access", "service_secrets", "nodes", "resources", "operations"):
            if not isinstance(value.get(key), dict):
                raise StateError(f"State.{key}: expected an object; restore a protected backup")

    def read(self) -> dict:
        try:
            check_private(self.directory, directory=True)
            marker = read_private_json(self.directory / "initialized.json")
            if marker != {"schema_version": 1, "project_id": self.project_id}:
                raise StateError("State initialization marker does not match this project")
            value = read_private_json(self.path)
        except FileNotFoundError:
            raise StateError("Missing state; restore a backup for an existing network or explicitly initialize a new network") from None
        self.validate(value)
        return value

    def save(self, value: dict) -> None:
        if not self._locked:
            raise StateError("Writing state requires the writer lock")
        self.validate(value)
        atomic_json(self.path, value)
