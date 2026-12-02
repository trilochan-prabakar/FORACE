"""Externally retained checkpoints for the local FORACE audit chain.

A checkpoint is useful only when its file is retained separately from the
SQLite database (for example, copied to read-only or off-host storage).
"""
import json
import os
import re
import sqlite3
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from forace.store import GENESIS_HASH, _verify_audit_connection

FORMAT = "FORACE-AUDIT-CHECKPOINT"
FORMAT_VERSION = 1
MAX_CHECKPOINT_BYTES = 64 * 1024


def _read_checkpoint(path):
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(Path(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Audit checkpoint must be a regular file")
        if info.st_size > MAX_CHECKPOINT_BYTES:
            raise ValueError("Audit checkpoint exceeds the maximum supported size")
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > MAX_CHECKPOINT_BYTES:
                raise ValueError("Audit checkpoint exceeds the maximum supported size")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _verified_prefix(db_path, requested_count=None):
    """Verify and read a chain prefix from one SQLite read transaction."""
    path = Path(db_path).resolve()
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")
        audit = _verify_audit_connection(connection)
        if audit["status"] not in {"valid", "empty"}:
            return audit, None, None
        current_count = audit["records_checked"]
        count = current_count if requested_count is None else requested_count
        if count > current_count:
            raise ValueError("Audit database is shorter than the checkpoint")
        if count == 0:
            head_hash = GENESIS_HASH
        else:
            row = connection.execute(
                "SELECT record_hash FROM audit_log WHERE id=?", (count,)
            ).fetchone()
            if row is None:
                raise ValueError("Audit database is shorter than the checkpoint")
            head_hash = row["record_hash"]
        return audit, count, head_hash
    finally:
        connection.close()


def create_audit_checkpoint(db_path, output_path):
    """Write a no-overwrite checkpoint for the currently verified chain tip."""
    audit, record_count, head_hash = _verified_prefix(db_path)
    if audit["status"] not in {"valid", "empty"}:
        raise RuntimeError(f"Refusing to checkpoint an invalid audit chain: {audit['message']}")
    checkpoint = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "record_count": record_count,
        "head_record_id": record_count,
        "head_hash": head_hash,
        "algorithm": "SHA-256",
    }
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Checkpoint destination already exists; choose a new path")
    payload = (json.dumps(checkpoint, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd, temporary_name = tempfile.mkstemp(prefix=".forace-checkpoint-", dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Hard-link publication is atomic and refuses to replace an existing path.
        os.link(temporary, destination, follow_symlinks=False)
        temporary.unlink()
        directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)
    return {"status": "created", "checkpoint": str(destination),
            "record_count": record_count, "head_hash": head_hash,
            "retention_warning": "Store this checkpoint separately from the database."}


def verify_audit_checkpoint(db_path, checkpoint_path):
    """Verify the current chain and ensure the saved prefix still has its anchored hash."""
    try:
        raw = _read_checkpoint(checkpoint_path)
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("Checkpoint must be a JSON object")
        required = {"format", "format_version", "created_at_utc", "record_count",
                    "head_record_id", "head_hash", "algorithm"}
        if set(value) != required:
            raise ValueError("Checkpoint fields are incomplete or unsupported")
        if value["format"] != FORMAT or value["format_version"] != FORMAT_VERSION:
            raise ValueError("Unsupported audit checkpoint format")
        if value["algorithm"] != "SHA-256":
            raise ValueError("Unsupported checkpoint hash algorithm")
        count = value["record_count"]
        if (type(count) is not int or count < 0
                or type(value["head_record_id"]) is not int or value["head_record_id"] != count):
            raise ValueError("Invalid checkpoint record count")
        if not isinstance(value["head_hash"], str) or re.fullmatch(r"[0-9a-f]{64}", value["head_hash"]) is None:
            raise ValueError("Invalid checkpoint head hash")
        created = datetime.fromisoformat(value["created_at_utc"])
        if created.tzinfo is None or created.utcoffset() is None or created.utcoffset().total_seconds() != 0:
            raise ValueError("Checkpoint timestamp must be UTC")
        audit, _, actual = _verified_prefix(db_path, count)
        if audit["status"] not in {"valid", "empty"}:
            return {"status": "invalid", "valid": False, "message": audit["message"], "audit": audit}
        valid = actual == value["head_hash"] and (count != 0 or value["head_hash"] == GENESIS_HASH)
        return {"status": "valid" if valid else "invalid", "valid": valid,
                "checkpoint_record_count": count, "current_record_count": audit["records_checked"],
                "checkpoint_head_hash": value["head_hash"], "current_prefix_hash": actual,
                "message": "Audit chain matches the externally retained checkpoint"
                if valid else "Audit chain prefix does not match the externally retained checkpoint",
                "audit": audit}
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, sqlite3.Error) as error:
        return {"status": "error", "valid": False, "message": str(error)}
