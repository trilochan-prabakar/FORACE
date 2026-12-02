"""Non-recursive-through-symlinks inventory scanner for a controlled lab root."""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .models import FileObservation
from .observer import observe_file


@dataclass(frozen=True)
class ScanError:
    path: str
    error: str


@dataclass(frozen=True)
class Inventory:
    root: str
    observations: tuple[FileObservation, ...]
    errors: tuple[ScanError, ...]


def scan_tree(root: str | os.PathLike[str]) -> Inventory:
    """Observe regular files below root without traversing symlink directories."""
    base = Path(root).absolute()
    if base.is_symlink():
        raise ValueError("inventory root must not be a symlink")
    if not base.exists() or not base.is_dir():
        raise NotADirectoryError(str(base))
    observations: list[FileObservation] = []
    errors: list[ScanError] = []

    def record_walk_error(exc: OSError) -> None:
        errors.append(ScanError(str(getattr(exc, "filename", None) or base), str(exc)))

    for current, directories, filenames in os.walk(
        base, topdown=True, followlinks=False, onerror=record_walk_error
    ):
        current_path = Path(current)
        kept_dirs = []
        for name in directories:
            candidate = current_path / name
            try:
                if candidate.is_symlink():
                    errors.append(ScanError(str(candidate), "symlink directory skipped"))
                else:
                    kept_dirs.append(name)
            except OSError as exc:
                errors.append(ScanError(str(candidate), str(exc)))
        directories[:] = kept_dirs
        for name in filenames:
            candidate = current_path / name
            try:
                mode = candidate.lstat().st_mode
                if stat.S_ISLNK(mode):
                    errors.append(ScanError(str(candidate), "symlink file skipped"))
                    continue
                if not stat.S_ISREG(mode):
                    continue
                observations.append(observe_file(candidate, source="inventory-scan"))
            except (OSError, ValueError, RuntimeError) as exc:
                errors.append(ScanError(str(candidate), str(exc)))
    observations.sort(key=lambda item: item.entry.path)
    errors.sort(key=lambda item: item.path)
    return Inventory(str(base), tuple(observations), tuple(errors))
