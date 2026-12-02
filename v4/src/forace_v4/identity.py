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


def _filesystem_type(mount_id: int | None) -> str:
    """Resolve the fd's filesystem type from mountinfo when available."""
    if mount_id is None or platform.system() != "Linux":
        return "unknown"
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.rstrip("\n").split()
                if not fields or fields[0] != str(mount_id) or "-" not in fields:
                    continue
                separator = fields.index("-")
                if separator + 1 < len(fields):
                    return fields[separator + 1]
    except OSError:
        pass
    return "unknown"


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


def identity_from_fd(fd: int, filesystem: str | None = None) -> ObjectIdentity:
    st = os.fstat(fd)
    mount_id = _mount_id(fd)
    fs_type = filesystem or _filesystem_type(mount_id)
    return ObjectIdentity(
        device=st.st_dev,
        inode=st.st_ino,
        generation=inode_generation(fd),
        mount_id=mount_id,
        filesystem=fs_type,
    )


def identity_from_path(path: str | os.PathLike[str]) -> ObjectIdentity:
    """Open a regular file without following a final-component symlink."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(Path(path), flags)
    try:
        import stat
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("identity adapter currently supports regular files only")
        return identity_from_fd(fd)
    finally:
        os.close(fd)
