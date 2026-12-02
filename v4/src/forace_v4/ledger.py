"""Append-only JSONL ledger with a verifiable SHA-256 hash chain."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def append_record(path: str | Path, payload: dict[str, Any]) -> str:
    """Append one record. Single-writer use is required; external anchoring is separate."""
    if not isinstance(payload, dict):
        raise TypeError("ledger payload must be a JSON object")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    previous = GENESIS
    if target.exists():
        verification = verify_ledger(target)
        if not verification["valid"]:
            raise ValueError("refusing to append to an invalid evidence ledger")
        previous = verification["last_hash"]
    envelope = {"previous_hash": previous, "payload": payload}
    current = hashlib.sha256(_canonical(envelope)).hexdigest()
    envelope["record_hash"] = current
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(envelope, sort_keys=True, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return current


def verify_ledger(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    previous = GENESIS
    count = 0
    if not target.exists():
        return {"valid": True, "records": 0, "last_hash": GENESIS}
    with target.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            try:
                envelope = json.loads(line)
                if not isinstance(envelope, dict):
                    raise TypeError("record envelope is not an object")
                claimed = envelope.pop("record_hash")
                if not isinstance(claimed, str) or len(claimed) != 64:
                    raise ValueError("record hash has invalid format")
                payload = envelope.get("payload")
                if not isinstance(payload, dict):
                    raise TypeError("record payload is not an object")
                if envelope.get("previous_hash") != previous:
                    return {
                        "valid": False, "records": count, "last_hash": previous,
                        "error": f"chain break at line {line_number}",
                    }
                actual = hashlib.sha256(_canonical(envelope)).hexdigest()
                if not hmac.compare_digest(actual, claimed):
                    return {
                        "valid": False, "records": count, "last_hash": previous,
                        "error": f"record hash mismatch at line {line_number}",
                    }
                previous = claimed
                count += 1
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                return {
                    "valid": False, "records": count, "last_hash": previous,
                    "error": f"invalid record at line {line_number}",
                }
    return {"valid": True, "records": count, "last_hash": previous}
