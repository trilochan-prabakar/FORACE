"""Linux inotify collector with explicit queue-overflow reporting.

Watches a directory tree recursively without following symlink directories.
The collector records raw event masks and reports queue overflow as a loss
marker; it does not pretend to reconstruct the missing events.
"""
from __future__ import annotations

import ctypes
import os
import select
import struct
import time
from dataclasses import dataclass
from pathlib import Path

if not hasattr(os, "O_CLOEXEC"):
    raise RuntimeError("FORACE inotify collector requires Linux")

IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_CLOSE_NOWRITE = 0x00000010
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_UNMOUNT = 0x00002000
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_EXCL_UNLINK = 0x04000000
IN_ISDIR = 0x40000000
WATCH_MASK = (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM |
              IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF |
              IN_MOVE_SELF | IN_UNMOUNT | IN_ONLYDIR | IN_DONT_FOLLOW |
              IN_EXCL_UNLINK)
EVENT_HEADER = struct.Struct("iIII")


@dataclass(frozen=True)
class InotifyEvent:
    wd: int
    mask: int
    cookie: int
    name: str
    observed_at: float

    @property
    def overflow(self) -> bool:
        return bool(self.mask & IN_Q_OVERFLOW)

    @property
    def event_class(self) -> str:
        if self.mask & (IN_CLOSE_WRITE | IN_MODIFY):
            return "close_write"
        if self.mask & IN_ATTRIB:
            return "attrib"
        if self.mask & (IN_MOVED_FROM | IN_MOVED_TO | IN_MOVE_SELF):
            return "rename"
        if self.mask & (IN_CREATE | IN_DELETE | IN_DELETE_SELF):
            return "namespace"
        return "other"


def parse_events(data: bytes, *, observed_at: float | None = None) -> list[InotifyEvent]:
    """Parse one read() buffer; reject truncated or malformed event records."""
    timestamp = time.time() if observed_at is None else observed_at
    events: list[InotifyEvent] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < EVENT_HEADER.size:
            raise ValueError("truncated inotify event header")
        wd, mask, cookie, name_len = EVENT_HEADER.unpack_from(data, offset)
        offset += EVENT_HEADER.size
        end = offset + name_len
        if end > len(data):
            raise ValueError("truncated inotify event name")
        raw_name = data[offset:end].split(b"\\0", 1)[0]
        name = os.fsdecode(raw_name) if raw_name else ""
        events.append(InotifyEvent(wd, mask, cookie, name, timestamp))
        offset = end
    return events


class InotifyCollector:
    """Recursive directory watcher. Symlink directories are never followed."""

    def __init__(self, root: str | os.PathLike[str]):
        if os.name != "posix" or not Path("/proc/sys/fs/inotify").exists():
            raise OSError("inotify collector is available only on Linux")
        self.root = Path(root).absolute()
        if self.root.is_symlink() or not self.root.is_dir():
            raise ValueError("watch root must be an existing, non-symlink directory")
        libc = ctypes.CDLL(None, use_errno=True)
        self._init = libc.inotify_init1
        self._init.argtypes = [ctypes.c_int]
        self._init.restype = ctypes.c_int
        self._add = libc.inotify_add_watch
        self._add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._add.restype = ctypes.c_int
        self._rm = libc.inotify_rm_watch
        self._rm.argtypes = [ctypes.c_int, ctypes.c_int]
        self._rm.restype = ctypes.c_int
        self.fd = self._init(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        self._paths: dict[int, Path] = {}
        self._closed = False
        try:
            self.add_tree(self.root)
        except Exception:
            self.close()
            raise

    def add_directory(self, path: Path) -> None:
        if path.is_symlink() or not path.is_dir():
            return
        wd = self._add(self.fd, os.fsencode(path), WATCH_MASK)
        if wd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), str(path))
        self._paths[wd] = path

    def add_tree(self, root: Path) -> None:
        for current, directories, _ in os.walk(root, followlinks=False):
            current_path = Path(current)
            self.add_directory(current_path)
            directories[:] = [name for name in directories
                              if not (current_path / name).is_symlink()]

    def read(self, timeout: float = 1.0) -> list[InotifyEvent]:
        if self._closed:
            raise RuntimeError("collector is closed")
        ready, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        if not ready:
            return []
        try:
            data = os.read(self.fd, 1024 * 1024)
        except BlockingIOError:
            return []
        events = parse_events(data)
        for event in events:
            if event.mask & IN_IGNORED:
                self._paths.pop(event.wd, None)
                continue
            parent = self._paths.get(event.wd)
            if parent is not None and event.mask & IN_ISDIR and event.mask & (IN_CREATE | IN_MOVED_TO):
                candidate = parent / event.name
                try:
                    self.add_tree(candidate)
                except OSError:
                    # The caller sees an explicit watch-registration error in
                    # the collector error stream in a future adapter revision.
                    # Do not silently claim full recursive coverage.
                    raise
        return events

    @property
    def watched_directories(self) -> int:
        return len(self._paths)

    def close(self) -> None:
        if not self._closed:
            os.close(self.fd)
            self._closed = True
            self._paths.clear()

    def __enter__(self) -> "InotifyCollector":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()