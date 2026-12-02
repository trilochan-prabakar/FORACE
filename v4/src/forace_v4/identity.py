"""Filesystem identity acquisition.

FS_IOC_GETVERSION is a Linux ioctl and is not a portable inode-generation API.
Failure is represented as generation=None; callers must abstain from durable
cross-gap identity claims in that case.
"""
from __future__ import annotations

import array
import fcntl
import os
import platform
import stat
from pathlib import Path

from .models import ObjectIdentity

# Linux uapi: _IOR('v', 1, long). Kernel handlers commonly write an int value
# through the supplied pointer; array('i') gives an appropriately sized buffer.
FS_IOC_GETVERSION = 0x80087601


def _mount_id(fd: int) -> int | None:
    """Read Linux mount ID from fdinfo when available."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def inode_generation(fd: int) -> int | None:
    """Return inode generation if FS_IOC_GETVERSION is supported."""
    if platform.system() != "Linux":
        return None
    value = array.array("i", [0])
    try:
        fcntl.ioctl(fd, FS_IOC_GETVERSION, value, True)
        return int(value[0]) & 0xFFFFFFFF
    except (OSError, ValueError, TypeError):
        return None


def identity_from_fd(fd: int, filesystem: str = "unknown") -> ObjectIdentity:
    st = os.fstat(fd)
    return ObjectIdentity(
        device=st.st_dev,
        inode=st.st_ino,
        generation=inode_generation(fd),
        mount_id=_mount_id(fd),
        filesystem=filesystem,
    )


def identity_from_path(path: str | os.PathLike[str]) -> ObjectIdentity:
    """Open a regular file without following a final-component symlink."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(Path(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("identity adapter currently supports regular files only")
        return identity_from_fd(fd)
    finally:
        os.close(fd)
