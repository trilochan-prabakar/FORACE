"""Safe, bounded inode-generation reuse probe for a user-selected test volume."""
from __future__ import annotations

import os
import platform
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .identity import identity_from_fd


def probe_identity_reuse(root: str | os.PathLike[str], iterations: int = 1000) -> dict[str, Any]:
    """Create/delete only private probe files and report observed inode reuse.

    This does not force inode reuse. A zero-reuse result is inconclusive.
    The temporary probe directory is removed even when the probe fails.
    """
    base = Path(root).absolute()
    if base.is_symlink() or not base.is_dir():
        raise ValueError("probe root must be an existing, non-symlink directory")
    if iterations < 1 or iterations > 100000:
        raise ValueError("iterations must be between 1 and 100000")
    temp_root = Path(tempfile.mkdtemp(prefix=".forace-identity-probe-", dir=base))
    seen: dict[int, set[int]] = {}
    inode_reuse = 0
    generation_distinguished = 0
    same_inode_same_generation = 0
    generation_available = 0
    filesystem = "unknown"
    device = None
    try:
        for index in range(iterations):
            path = temp_root / f"probe-{index:06d}"
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                identity = identity_from_fd(fd)
            finally:
                os.close(fd)
            filesystem = identity.filesystem
            device = identity.device
            if identity.generation is not None:
                generation_available += 1
            previous_generations = seen.get(identity.inode)
            if previous_generations is not None:
                inode_reuse += 1
                if identity.generation is not None and identity.generation in previous_generations:
                    same_inode_same_generation += 1
                elif identity.generation is not None and previous_generations:
                    generation_distinguished += 1
            seen.setdefault(identity.inode, set())
            if identity.generation is not None:
                seen[identity.inode].add(identity.generation)
            path.unlink()
        return {
            "platform": platform.platform(),
            "filesystem": filesystem,
            "device": device,
            "iterations": iterations,
            "unique_inode_numbers": len(seen),
            "inode_reuse_observations": inode_reuse,
            "generation_available_observations": generation_available,
            "generation_distinguished_reuses": generation_distinguished,
            "same_inode_same_generation_reuses": same_inode_same_generation,
            "interpretation": (
                "inode reuse was observed and generation values differed in some cases" if generation_distinguished else
                "inode reuse was observed without a differing available generation" if same_inode_same_generation else
                "no inode reuse was observed; this run cannot validate reuse handling" if inode_reuse == 0 else
                "inode reuse was observed but generation was unavailable for comparison"
            ),
            "warning": "A bounded probe is environment-specific; it does not prove generation uniqueness or behaviour across reboot, wraparound, snapshots, or other filesystems.",
        }
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
