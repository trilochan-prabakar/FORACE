"""Deterministic cross-scan analysis for FORACE V3.

The output describes transitions between point-in-time observations. It never
claims to recover transient states between scans.
"""
import sqlite3
from pathlib import Path

from forace.investigations import get_investigation, verify_investigations
from forace.observations import verify_observation_history
from forace.store import get_connection


def _path_blocked(path, errors):
    for failed in errors:
        failed = failed.rstrip("/")
        if failed in {"", "."} or path == failed or path.startswith(failed + "/"):
            return True
    return False


def _load_scan(connection, scan_id):
    row = connection.execute("SELECT * FROM scan_runs WHERE id=?", (scan_id,)).fetchone()
    if row is None:
        raise ValueError(f"Scan not found: {scan_id}")
    files = {
        r["file_path"]: dict(r)
        for r in connection.execute(
            "SELECT file_path,sha256,size,mode,uid,gid,mtime_ns "
            "FROM file_observations WHERE scan_id=?", (scan_id,)
        )
    }
    errors = {
        r["path"]: r["error"]
        for r in connection.execute(
            "SELECT path,error FROM observation_errors WHERE scan_id=?", (scan_id,)
        )
    }
    return dict(row), files, errors


def _compare_loaded(before, after):
    before_row, before_files, before_errors = before
    after_row, after_files, after_errors = after
    changes, gaps = [], []
    paths = sorted(set(before_files) | set(after_files))
    for path in paths:
        old, new = before_files.get(path), after_files.get(path)
        old_blocked = before_row["status"] == "failed" or _path_blocked(path, before_errors)
        new_blocked = after_row["status"] == "failed" or _path_blocked(path, after_errors)
        if old is None and new is not None:
            if old_blocked:
                gaps.append({"file_path": path, "classification": "unknown",
                             "reason": "Earlier scan did not establish this path's state"})
            else:
                changes.append({"file_path": path, "change": "added",
                                "before": None, "after": new})
        elif old is not None and new is None:
            if new_blocked or _path_blocked(path, after_errors):
                gaps.append({"file_path": path, "classification": "unknown",
                             "reason": "Later scan could not observe this path"})
            else:
                changes.append({"file_path": path, "change": "deleted",
                                "before": old, "after": None})
        elif old is not None and new is not None:
            fields = []
            if old["sha256"] != new["sha256"]:
                fields.append("content")
            for field in ("size", "mode", "uid", "gid", "mtime_ns"):
                if old[field] != new[field]:
                    fields.append(field)
            if fields:
                changes.append({
                    "file_path": path,
                    "change": "modified" if "content" in fields else "metadata_changed",
                    "changed_fields": fields,
                    "before": old,
                    "after": new,
                })
    for path, error in sorted(after_errors.items()):
        gaps.append({"file_path": path, "classification": "observation_error",
                     "reason": error})
    return changes, gaps


def compare_scans(db_path, before_scan_id, after_scan_id):
    """Compare two recorded scans, rejecting reverse or identical scan order."""
    if type(before_scan_id) is not int or type(after_scan_id) is not int:
        raise ValueError("Scan IDs must be integers")
    if before_scan_id == after_scan_id:
        raise ValueError("Choose two different scan IDs")
    verification = verify_observation_history(db_path)
    if verification["status"] not in {"valid", "empty"}:
        raise RuntimeError(f"Observation history is not verified: {verification['message']}")
    connection = get_connection(db_path)
    try:
        before = _load_scan(connection, before_scan_id)
        after = _load_scan(connection, after_scan_id)
        order = (before[0]["completed_at_utc"], before[0]["id"]) < (
            after[0]["completed_at_utc"], after[0]["id"]
        )
        if not order:
            raise ValueError("before_scan_id must identify an earlier scan than after_scan_id")
        changes, gaps = _compare_loaded(before, after)
        return {
            "before_scan_id": before_scan_id,
            "after_scan_id": after_scan_id,
            "before_status": before[0]["status"],
            "after_status": after[0]["status"],
            "changes": changes,
            "observation_gaps": gaps,
            "change_count": len(changes),
            "gap_count": len(gaps),
            "interpretation": (
                "Transitions describe only the two selected point-in-time observations. "
                "They do not establish when within the interval a change occurred."
            ),
        }
    finally:
        connection.close()


def build_timeline(db_path, investigation_id):
    """Build a chronological, provenance-linked case timeline."""
    verification = verify_observation_history(db_path)
    if verification["status"] not in {"valid", "empty"}:
        raise RuntimeError(f"Observation history is not verified: {verification['message']}")
    case_integrity = verify_investigations(db_path)
    if case_integrity["status"] != "valid":
        raise RuntimeError(f"Investigation records are not verified: {case_integrity['message']}")
    case = get_investigation(db_path, investigation_id)
    connection = get_connection(db_path)
    try:
        selected = {row["id"] for row in case["scans"]}
        events = []
        previous = None
        for scan_id in sorted(
            selected,
            key=lambda sid: (
                connection.execute(
                    "SELECT completed_at_utc FROM scan_runs WHERE id=?", (sid,)
                ).fetchone()[0], sid
            ),
        ):
            current = _load_scan(connection, scan_id)
            row, files, errors = current
            events.append({
                "timestamp_utc": row["completed_at_utc"], "event_type": "scan",
                "scan_id": scan_id, "status": row["status"], "trigger": row["trigger"],
                "files_observed": row["files_observed"], "errors_count": row["errors_count"],
                "manifest_sha256": row["manifest_sha256"],
            })
            if row["status"] == "failed":
                events.append({
                    "timestamp_utc": row["completed_at_utc"], "event_type": "scan_failed",
                    "scan_id": scan_id, "description": row["error_message"] or "Scan failed",
                })
            for path, message in sorted(errors.items()):
                events.append({
                    "timestamp_utc": row["completed_at_utc"], "event_type": "observation_error",
                    "scan_id": scan_id, "file_path": path, "description": message,
                })
            if previous is not None:
                changes, gaps = _compare_loaded(previous, current)
                for change in changes:
                    events.append({
                        "timestamp_utc": row["completed_at_utc"],
                        "event_type": "file_" + change["change"],
                        "scan_id": scan_id, **change,
                    })
                for gap in gaps:
                    events.append({
                        "timestamp_utc": row["completed_at_utc"],
                        "event_type": "observation_gap", "scan_id": scan_id, **gap,
                    })
            previous = current

        finding_ids = {row["id"] for row in case["findings"]}
        if finding_ids:
            placeholders = ",".join("?" for _ in finding_ids)
            for row in connection.execute(
                f"SELECT id,timestamp_utc,file_path,change_type,rule_id,severity,attack_id,explanation,scan_id "
                f"FROM findings WHERE id IN ({placeholders})", tuple(sorted(finding_ids))
            ):
                events.append({
                    "timestamp_utc": row["timestamp_utc"], "event_type": "finding",
                    "finding_id": row["id"], "scan_id": row["scan_id"],
                    "file_path": row["file_path"], "change_type": row["change_type"],
                    "rule_id": row["rule_id"], "severity": row["severity"],
                    "attack_id": row["attack_id"], "explanation": row["explanation"],
                })
        for note in case["notes"]:
            events.append({
                "timestamp_utc": note["created_at_utc"], "event_type": "analyst_note",
                "note_id": note["id"], "description": note["note"],
            })
        events.sort(key=lambda item: (
            item["timestamp_utc"], item.get("scan_id", 0),
            item["event_type"], item.get("file_path", ""), item.get("finding_id", 0),
        ))
        return {
            "investigation": {
                "id": case["id"], "title": case["title"],
                "description": case["description"], "status": case["status"],
            },
            "events": events,
            "event_count": len(events),
            "scan_count": len(case["scans"]),
            "finding_count": len(case["findings"]),
            "evidence_verification": verification,
            "limitations": [
                "Events are reconstructed only from persisted point-in-time scans and stored findings.",
                "A change is bounded by the timestamps of observations; its exact occurrence time is unknown.",
                "A path affected by scanner errors is classified as unknown, not as added or deleted.",
                "Watchdog notifications are not a complete raw filesystem event stream.",
            ],
        }
    finally:
        connection.close()


def compare_case_scans(db_path, investigation_id):
    case = get_investigation(db_path, investigation_id)
    scans = case["scans"]
    results = []
    for before, after in zip(scans, scans[1:]):
        results.append(compare_scans(db_path, before["id"], after["id"]))
    return results
