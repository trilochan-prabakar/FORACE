"""Safe regular-file observation for the Linux research prototype."""
from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path

from .identity import identity_from_fd
from .models import FileObservation, FileState, NamespaceEntry


def observe_file(path: str | os.PathLike[str], *, source: str = "live") -> FileObservation:
    """Hash a regular file through one no-follow file descriptor.

    fstat is performed before and after reading. If identity or size changes
    during the read, the observation is rejected rather than silently mixed.
    """
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("only regular files are supported")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(fd)
        stable = (
            before.st_dev == after.st_dev
            and before.st_ino == after.st_ino
            and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
            and getattr(before, "st_ctime_ns", None) == getattr(after, "st_ctime_ns", None)
            and stat.S_IMODE(before.st_mode) == stat.S_IMODE(after.st_mode)
            and getattr(before, "st_uid", None) == getattr(after, "st_uid", None)
            and getattr(before, "st_gid", None) == getattr(after, "st_gid", None)
        )
        if not stable:
            raise RuntimeError("file changed while being observed; retry required")
        identity = identity_from_fd(fd)
        state = FileState(
            sha256=digest.hexdigest(),
            size=after.st_size,
            mode=stat.S_IMODE(after.st_mode),
            mtime_ns=after.st_mtime_ns,
            uid=getattr(after, "st_uid", None),
            gid=getattr(after, "st_gid", None),
            ctime_ns=getattr(after, "st_ctime_ns", None),
        )
        return FileObservation(
            observed_at=time.time(),
            entry=NamespaceEntry(path=str(target), object_identity=identity),
            state=state,
            source=source,
            verified=True,
        )
    finally:
        os.close(fd)
