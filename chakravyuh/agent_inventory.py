"""Read an owner-pinned task configuration without opening native authority."""

import os
from pathlib import Path
import stat

from chakravyuh.agent_authority import roots
from chakravyuh.decision_log import _decode, _private
from chakravyuh.evidence import digest


MAX_CONFIGURATION_BYTES = 16384  # Same bound as the native task authority.


def read_task_configuration(path, owner_public, deployment, pin):
    path = Path(path)
    _private(path.parent, directory=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > MAX_CONFIGURATION_BYTES):
            raise ValueError('bounded private task configuration required')
        raw = stream.read(MAX_CONFIGURATION_BYTES + 1)
    if len(raw) > MAX_CONFIGURATION_BYTES:
        raise ValueError('task configuration capacity')
    try:
        envelope = _decode(raw)
        matches = digest(envelope) == pin
    except RecursionError as error:
        raise ValueError('task configuration depth') from error
    if not matches:
        raise ValueError('task configuration pin differs')
    return roots(envelope, owner_public, deployment)
