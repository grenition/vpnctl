import hashlib
from io import BytesIO
import os
from pathlib import Path
import tempfile
import zipfile

from vpnctl.state import StateError, check_private, private_directory, sync_directory


def build_package(directory):
    output = BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(Path(__file__).parent.glob('*.py')):
            entry = zipfile.ZipInfo('vpnctl/' + path.name, (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            archive.writestr(entry, path.read_bytes())
    payload = output.getvalue()
    package_id = hashlib.sha256(payload).hexdigest()
    private_directory(directory)
    destination = directory / (package_id + '.zip')
    if destination.exists():
        check_private(destination)
        if destination.read_bytes() != payload:
            raise StateError('Saved node runtime package changed')
    else:
        descriptor, temporary = tempfile.mkstemp(dir=directory, prefix='.candidate-')
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            sync_directory(directory)
        finally:
            Path(temporary).unlink(missing_ok=True)
    return package_id, destination
