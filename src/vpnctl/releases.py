from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import tempfile

from vpnctl.node_runtime import digest, verify_files
from vpnctl.state import atomic_json, private_directory, read_private_json, sync_directory


@dataclass(frozen=True)
class Release:
    id: str
    path: Path
    manifest: dict


def save_release(directory: Path, config: dict, check: dict, *, engine_version: str,
                 config_revision: str, policy_revision: str, health: list[dict], geodata_required: bool, updates: dict | None = None) -> Release:
    contents = {name: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
                for name, value in (('config.json', config), ('check.json', check))}
    if updates is not None:
        contents['update.json'] = (json.dumps(updates, sort_keys=True, indent=2) + '\n').encode()
    manifest = {'schema_version': 1, 'engine_version': engine_version, 'config_revision': config_revision,
                'policy_revision': policy_revision, 'geodata_required': geodata_required, 'health': health,
                'files': {name: hashlib.sha256(content).hexdigest() for name, content in contents.items()}}
    if updates is not None:
        manifest['geodata_updates'] = True
    release_id = digest(manifest)
    private_directory(directory)
    destination = directory / release_id
    if destination.exists():
        if read_private_json(destination / 'manifest.json') != manifest:
            raise ValueError('Saved release manifest was modified')
        verify_files(destination, manifest['files'])
    else:
        with tempfile.TemporaryDirectory(prefix='.candidate-', dir=directory) as temporary:
            path = Path(temporary)
            for name, content in contents.items():
                descriptor = os.open(path / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
            atomic_json(path / 'manifest.json', manifest)
            path.rename(destination)
            sync_directory(directory)
    return Release(release_id, destination, manifest)
