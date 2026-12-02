"""FORACE V3 investigation cases built on the V2 observation ledger.

All mutations are local SQLite transactions and are mirrored to the existing
hash-chained audit log. The module never treats an unobserved path as a deletion.
"""
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from forace.store import (
    _append_audit_in_transaction,
    _verify_audit_connection,
    canonical_json,
    get_connection,
)


def _now():
    return datetime.now(timezone.utc).isoformat()


def ensure_investigation_schema(db_path):
    """Add the V3 case tables without changing or rebuilding V1/V2 records."""
    connection = get_connection(db_path)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > 5:
            raise RuntimeError(f"Database schema {version} is newer than supported schema 5")
        required = {"scan_runs", "file_observations", "observation_errors"}
        present = {r[0] for r in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        if not required <= present:
            raise RuntimeError("Initialize FORACE V2 observation history before V3 investigations")
        connection.executescript("""
        CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 200),
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL CHECK(status IN ('open','closed')),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS investigation_scans (
            investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE RESTRICT,
            added_at_utc TEXT NOT NULL,
            PRIMARY KEY(investigation_id, scan_id)
        );
        CREATE TABLE IF NOT EXISTS investigation_findings (
            investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE RESTRICT,
            added_at_utc TEXT NOT NULL,
            PRIMARY KEY(investigation_id, finding_id)
        );
        CREATE TABLE IF NOT EXISTS investigation_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            note TEXT NOT NULL CHECK(length(trim(note)) BETWEEN 1 AND 10000),
            created_at_utc TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_investigations_updated
            ON investigations(updated_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_investigation_scans_scan
            ON investigation_scans(scan_id);
        CREATE INDEX IF NOT EXISTS idx_investigation_findings_finding
            ON investigation_findings(finding_id);
        """)
        connection.execute("PRAGMA user_version = 5")
        connection.commit()
    finally:
        connection.close()
    return Path(db_path)


def _begin(connection):
    connection.execute("BEGIN IMMEDIATE")
    status = _verify_audit_connection(connection)
    if status["status"] not in {"empty", "valid"}:
        raise RuntimeError(
            f"Refusing investigation mutation because audit chain is {status['status']}: "
            f"{status['message']}"
        )


def _event(connection, event_type, payload, timestamp):
    return _append_audit_in_transaction(
        connection, event_type, canonical_json(payload), timestamp
    )


def _touch_case(connection, case_id, timestamp):
    row = connection.execute(
        "SELECT title,description,status FROM investigations WHERE id=?", (case_id,)
    ).fetchone()
    _event(connection, "investigation_updated", {
        "investigation_id": case_id, "title": row["title"],
        "description": row["description"], "status": row["status"],
        "updated_at_utc": timestamp,
    }, timestamp)


def create_investigation(db_path, title, description=""):
    if not isinstance(title, str) or not title.strip() or len(title.strip()) > 200:
        raise ValueError("title must contain 1-200 non-whitespace characters")
    if not isinstance(description, str) or len(description) > 10000:
        raise ValueError("description must be a string of at most 10000 characters")
    case_id, now = str(uuid.uuid4()), _now()
    connection = get_connection(db_path)
    try:
        _begin(connection)
        connection.execute(
            "INSERT INTO investigations VALUES(?,?,?,?,?,?)",
            (case_id, title.strip(), description, "open", now, now),
        )
        _event(connection, "investigation_created", {
            "investigation_id": case_id, "title": title.strip(),
            "description": description, "status": "open",
            "created_at_utc": now, "updated_at_utc": now,
        }, now)
        connection.commit()
        return get_investigation(db_path, case_id)
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _require_case(connection, case_id):
    row = connection.execute(
        "SELECT * FROM investigations WHERE id=?", (case_id,)
    ).fetchone()
    if row is None:
        raise ValueError(f"Investigation not found: {case_id}")
    return row


def add_scan(db_path, case_id, scan_id):
    if type(scan_id) is not int or scan_id < 1:
        raise ValueError("scan_id must be a positive integer")
    now = _now()
    connection = get_connection(db_path)
    try:
        _begin(connection)
        _require_case(connection, case_id)
        if connection.execute("SELECT 1 FROM scan_runs WHERE id=?", (scan_id,)).fetchone() is None:
            raise ValueError(f"Scan not found: {scan_id}")
        connection.execute(
            "INSERT INTO investigation_scans VALUES(?,?,?)",
            (case_id, scan_id, now),
        )
        connection.execute(
            "UPDATE investigations SET updated_at_utc=? WHERE id=?", (now, case_id)
        )
        _touch_case(connection, case_id, now)
        _event(connection, "investigation_scan_added", {
            "investigation_id": case_id, "scan_id": scan_id, "added_at_utc": now,
        }, now)
        connection.commit()
        return get_investigation(db_path, case_id)
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def add_finding(db_path, case_id, finding_id):
    if type(finding_id) is not int or finding_id < 1:
        raise ValueError("finding_id must be a positive integer")
    now = _now()
    connection = get_connection(db_path)
    try:
        _begin(connection)
        _require_case(connection, case_id)
        finding = connection.execute(
            "SELECT id,scan_id FROM findings WHERE id=?", (finding_id,)
        ).fetchone()
        if finding is None:
            raise ValueError(f"Finding not found: {finding_id}")
        if finding["scan_id"] is not None and connection.execute(
            "SELECT 1 FROM investigation_scans WHERE investigation_id=? AND scan_id=?",
            (case_id, finding["scan_id"]),
        ).fetchone() is None:
            raise ValueError(
                f"Finding {finding_id} belongs to scan {finding['scan_id']}; "
                "associate that scan with the investigation before adding the finding"
            )
        connection.execute(
            "INSERT INTO investigation_findings VALUES(?,?,?)",
            (case_id, finding_id, now),
        )
        connection.execute(
            "UPDATE investigations SET updated_at_utc=? WHERE id=?", (now, case_id)
        )
        _touch_case(connection, case_id, now)
        _event(connection, "investigation_finding_added", {
            "investigation_id": case_id, "finding_id": finding_id,
            "scan_id": finding["scan_id"], "added_at_utc": now,
        }, now)
        connection.commit()
        return get_investigation(db_path, case_id)
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def add_note(db_path, case_id, note):
    if not isinstance(note, str) or not note.strip() or len(note) > 10000:
        raise ValueError("note must contain 1-10000 non-whitespace characters")
    now = _now()
    connection = get_connection(db_path)
    try:
        _begin(connection)
        _require_case(connection, case_id)
        cursor = connection.execute(
            "INSERT INTO investigation_notes(investigation_id,note,created_at_utc) VALUES(?,?,?)",
            (case_id, note.strip(), now),
        )
        connection.execute(
            "UPDATE investigations SET updated_at_utc=? WHERE id=?", (now, case_id)
        )
        _touch_case(connection, case_id, now)
        _event(connection, "investigation_note_added", {
            "investigation_id": case_id, "note_id": cursor.lastrowid,
            "note": note.strip(), "created_at_utc": now,
        }, now)
        connection.commit()
        return get_investigation(db_path, case_id)
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def update_investigation(db_path, case_id, *, title=None, description=None, status=None):
    if title is None and description is None and status is None:
        raise ValueError("Supply at least one field to update")
    if title is not None and (
        not isinstance(title, str) or not title.strip() or len(title.strip()) > 200
    ):
        raise ValueError("title must contain 1-200 non-whitespace characters")
    if description is not None and (
        not isinstance(description, str) or len(description) > 10000
    ):
        raise ValueError("description must be a string of at most 10000 characters")
    if status is not None and status not in {"open", "closed"}:
        raise ValueError("status must be open or closed")
    now = _now()
    connection = get_connection(db_path)
    try:
        _begin(connection)
        current = _require_case(connection, case_id)
        new_title = title.strip() if title is not None else current["title"]
        new_description = description if description is not None else current["description"]
        new_status = status if status is not None else current["status"]
        connection.execute(
            "UPDATE investigations SET title=?,description=?,status=?,updated_at_utc=? WHERE id=?",
            (new_title, new_description, new_status, now, case_id),
        )
        _event(connection, "investigation_updated", {
            "investigation_id": case_id, "title": new_title,
            "description": new_description, "status": new_status,
            "updated_at_utc": now,
        }, now)
        connection.commit()
        return get_investigation(db_path, case_id)
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def list_investigations(db_path, limit=100):
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    path = Path(db_path)
    if not path.exists():
        return []
    connection = get_connection(path)
    try:
        return [dict(row) for row in connection.execute(
            "SELECT i.*, (SELECT COUNT(*) FROM investigation_scans s "
            "WHERE s.investigation_id=i.id) AS scan_count, "
            "(SELECT COUNT(*) FROM investigation_findings f "
            "WHERE f.investigation_id=i.id) AS finding_count "
            "FROM investigations i ORDER BY updated_at_utc DESC LIMIT ?", (limit,)
        )]
    finally:
        connection.close()


def get_investigation(db_path, case_id):
    path = Path(db_path)
    if not path.exists():
        raise ValueError(f"Database does not exist: {path}")
    connection = get_connection(path)
    try:
        case = connection.execute(
            "SELECT * FROM investigations WHERE id=?", (case_id,)
        ).fetchone()
        if case is None:
            raise ValueError(f"Investigation not found: {case_id}")
        result = dict(case)
        result["scans"] = [dict(row) for row in connection.execute(
            "SELECT s.id,s.started_at_utc,s.completed_at_utc,s.trigger,s.mode,s.status,"
            "s.files_observed,s.errors_count,s.findings_count,s.manifest_sha256 "
            "FROM investigation_scans x JOIN scan_runs s ON s.id=x.scan_id "
            "WHERE x.investigation_id=? ORDER BY s.completed_at_utc,s.id", (case_id,)
        )]
        result["findings"] = [dict(row) for row in connection.execute(
            "SELECT f.* FROM investigation_findings x JOIN findings f ON f.id=x.finding_id "
            "WHERE x.investigation_id=? ORDER BY f.timestamp_utc,f.id", (case_id,)
        )]
        result["notes"] = [dict(row) for row in connection.execute(
            "SELECT id,note,created_at_utc FROM investigation_notes "
            "WHERE investigation_id=? ORDER BY id", (case_id,)
        )]
        return result
    finally:
        connection.close()


def verify_investigations(db_path):
    """Check the audit chain and ensure every case record has an audit event."""
    path = Path(db_path)
    if not path.exists():
        return {"status": "missing", "valid": False, "message": "Database does not exist"}
    connection = get_connection(path)
    try:
        tables = {r[0] for r in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        if "investigations" not in tables:
            return {"status": "unavailable", "valid": False,
                    "message": "V3 investigation schema is not installed"}
        chain = _verify_audit_connection(connection)
        if chain["status"] not in {"empty", "valid"}:
            return {"status": "invalid", "valid": False,
                    "message": f"Audit chain {chain['status']}: {chain['message']}"}
        fk = connection.execute("PRAGMA foreign_key_check").fetchall()
        if fk:
            return {"status": "invalid", "valid": False,
                    "message": "Investigation database contains foreign-key violations"}
        events = {}
        for row in connection.execute(
            "SELECT event_type,record_data FROM audit_log WHERE event_type LIKE 'investigation_%' ORDER BY id"
        ):
            data = json.loads(row["record_data"])
            events.setdefault(row["event_type"], []).append(data)
        created = events.get("investigation_created", [])
        current_cases = {
            row["id"]: row for row in connection.execute("SELECT * FROM investigations")
        }
        created_by_id = {}
        for item in created:
            case_id = item.get("investigation_id")
            if not isinstance(case_id, str) or case_id in created_by_id:
                return {"status": "invalid", "valid": False,
                        "message": "Missing or duplicate investigation creation audit event"}
            created_by_id[case_id] = item
        if set(created_by_id) != set(current_cases):
            return {"status": "invalid", "valid": False,
                    "message": "Investigation records do not match creation audit events"}

        # Reconstruct the expected current case state from its creation event and
        # subsequent update events; this detects edits that bypassed the audit log.
        latest_state = {
            case_id: {
                "investigation_id": case_id, "title": item.get("title"),
                "description": item.get("description"), "status": item.get("status"),
                "created_at_utc": item.get("created_at_utc"),
                "updated_at_utc": item.get("updated_at_utc"),
            }
            for case_id, item in created_by_id.items()
        }
        for item in events.get("investigation_updated", []):
            case_id = item.get("investigation_id")
            if case_id not in latest_state:
                return {"status": "invalid", "valid": False,
                        "message": "Update audit event references an unknown investigation"}
            latest_state[case_id].update(item)
        current_state = {
            case_id: {
                "investigation_id": case_id, "title": row["title"],
                "description": row["description"], "status": row["status"],
                "created_at_utc": row["created_at_utc"],
                "updated_at_utc": row["updated_at_utc"],
            }
            for case_id, row in current_cases.items()
        }
        if latest_state != current_state:
            return {"status": "invalid", "valid": False,
                    "message": "Investigation current state does not match its audit history"}

        expected = {
            "investigation_scan_added": [
                {"investigation_id": r["investigation_id"], "scan_id": r["scan_id"],
                 "added_at_utc": r["added_at_utc"]}
                for r in connection.execute("SELECT * FROM investigation_scans")
            ],
            "investigation_finding_added": [
                {"investigation_id": r["investigation_id"], "finding_id": r["finding_id"],
                 "scan_id": r["scan_id"], "added_at_utc": r["added_at_utc"]}
                for r in connection.execute(
                    "SELECT x.investigation_id,x.finding_id,x.added_at_utc,f.scan_id FROM investigation_findings x "
                    "JOIN findings f ON f.id=x.finding_id"
                )
            ],
            "investigation_note_added": [
                {"investigation_id": r["investigation_id"], "note_id": r["id"], "note": r["note"], "created_at_utc": r["created_at_utc"]}
                for r in connection.execute("SELECT * FROM investigation_notes")
            ],
        }
        for event_type, expected_rows in expected.items():
            actual_rows = events.get(event_type, [])
            if sorted(actual_rows, key=canonical_json) != sorted(expected_rows, key=canonical_json):
                return {"status": "invalid", "valid": False,
                        "message": f"Investigation records do not match {event_type} audit events"}
        return {"status": "valid", "valid": True,
                "message": "Investigation records match the audit chain"}
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError) as error:
        return {"status": "error", "valid": False, "message": str(error)}
    finally:
        connection.close()
