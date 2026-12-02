import ast
import json
import sqlite3
from pathlib import Path

import pytest

from forace.investigation_analysis import build_timeline, compare_scans
from forace.investigation_evidence import (
    export_investigation, verify_case_evidence, verify_export,
)
from forace.investigations import (
    add_finding, add_note, add_scan, create_investigation,
    ensure_investigation_schema, update_investigation, verify_investigations,
)
from forace.observations import ensure_observation_schema, record_failed_scan, record_scan
from forace.store import initialize_database


def _scan(path_digest, *, files=None, errors=None):
    default = {
        "etc/alpha.conf": {
            "sha256": path_digest, "size": 10, "mode": 420,
            "uid": 1000, "gid": 1000, "mtime_ns": 100,
        }
    }
    return {"files": default if files is None else files, "errors": errors or {}}


def _file(digest, mtime=100):
    return {
        "sha256": digest, "size": 10, "mode": 420,
        "uid": 1000, "gid": 1000, "mtime_ns": mtime,
    }


def _database(tmp_path):
    db = tmp_path / "forace.db"
    initialize_database(db)
    ensure_observation_schema(db)
    ensure_investigation_schema(db)
    return db


def _two_scans(db):
    finding = {
        "file_path": "etc/alpha.conf", "change_type": "modified",
        "rule_id": "R01", "severity": "High", "attack_id": "T1021.004",
        "explanation": "Synthetic SSH root-login change",
    }
    first = record_scan(
        db, _scan("a" * 64), trigger="manual", mode="smart", findings_count=1,
        started_at_utc="2026-01-01T10:00:00+00:00",
        completed_at_utc="2026-01-01T10:00:01+00:00",
        finding_records=[{"finding": finding, "fingerprint": "f" * 64}],
    )
    second_files = {
        "etc/alpha.conf": _file("b" * 64, 200),
        "etc/new.conf": _file("c" * 64, 200),
    }
    second = record_scan(
        db, {"files": second_files, "errors": {"etc/missing.conf": "Permission denied"}},
        trigger="reconciliation", mode="smart", findings_count=0,
        started_at_utc="2026-01-01T10:05:00+00:00",
        completed_at_utc="2026-01-01T10:05:01+00:00",
    )
    return first, second


def test_cross_scan_comparison_reconstructs_changes_and_gaps(tmp_path):
    db = _database(tmp_path)
    first, second = _two_scans(db)
    result = compare_scans(db, first["scan_id"], second["scan_id"])
    assert result["change_count"] == 2
    assert {row["change"] for row in result["changes"]} == {"modified", "added"}
    assert result["gap_count"] == 1
    assert result["observation_gaps"][0]["file_path"] == "etc/missing.conf"


def test_partial_scan_never_turns_unobserved_path_into_deletion(tmp_path):
    db = _database(tmp_path)
    first = record_scan(db, _scan("a" * 64), trigger="manual", mode="smart", findings_count=0,
                        started_at_utc="2026-01-01T10:00:00+00:00",
                        completed_at_utc="2026-01-01T10:00:01+00:00")
    second = record_scan(db, {"files": {}, "errors": {"etc/alpha.conf": "Permission denied"}},
                         trigger="reconciliation", mode="smart", findings_count=0,
                         started_at_utc="2026-01-01T10:05:00+00:00",
                         completed_at_utc="2026-01-01T10:05:01+00:00")
    result = compare_scans(db, first["scan_id"], second["scan_id"])
    assert not any(row["change"] == "deleted" for row in result["changes"])
    assert result["observation_gaps"][0]["classification"] == "unknown"


def test_case_records_are_audit_linked_and_timeline_has_provenance(tmp_path):
    db = _database(tmp_path)
    first, second = _two_scans(db)
    case = create_investigation(db, "SSH configuration investigation", "Controlled synthetic scenario")
    add_scan(db, case["id"], first["scan_id"])
    add_scan(db, case["id"], second["scan_id"])
    with sqlite3.connect(db) as connection:
        finding_id = connection.execute("SELECT id FROM findings").fetchone()[0]
    add_finding(db, case["id"], finding_id)
    add_note(db, case["id"], "Observed an SSH configuration transition.")
    update_investigation(db, case["id"], status="closed")
    assert verify_investigations(db)["status"] == "valid"
    evidence = verify_case_evidence(db, case["id"])
    assert evidence["valid"] is True
    timeline = build_timeline(db, case["id"])
    assert timeline["scan_count"] == 2
    assert timeline["finding_count"] == 1
    assert any(row["event_type"] == "file_modified" for row in timeline["events"])
    assert any(row["event_type"] == "analyst_note" for row in timeline["events"])


def test_case_metadata_tampering_is_detected(tmp_path):
    db = _database(tmp_path)
    case = create_investigation(db, "Original title")
    with sqlite3.connect(db) as connection:
        connection.execute("UPDATE investigations SET title='Forged title' WHERE id=?", (case["id"],))
    result = verify_investigations(db)
    assert result["status"] == "invalid"


def test_investigation_export_verifies_and_detects_artifact_tampering(tmp_path):
    db = _database(tmp_path)
    first, second = _two_scans(db)
    case = create_investigation(db, "Export validation")
    add_scan(db, case["id"], first["scan_id"])
    add_scan(db, case["id"], second["scan_id"])
    with sqlite3.connect(db) as connection:
        finding_id = connection.execute("SELECT id FROM findings").fetchone()[0]
    add_finding(db, case["id"], finding_id)
    add_note(db, case["id"], "Evidence package test")
    destination = tmp_path / "case-export"
    result = export_investigation(db, case["id"], destination)
    assert result["status"] == "exported"
    assert {"case.json", "report.html", "timeline.csv", "manifest.json", "manifest.sha256"} == {
        path.name for path in destination.iterdir()
    }
    assert verify_export(destination)["valid"] is True
    package = json.loads((destination / "case.json").read_text(encoding="utf-8"))
    assert package["format"] == "FORACE-INVESTIGATION"
    (destination / "report.html").write_text("tampered", encoding="utf-8")
    assert verify_export(destination)["valid"] is False


def test_export_refuses_unverified_source_evidence(tmp_path):
    db = _database(tmp_path)
    first, _ = _two_scans(db)
    case = create_investigation(db, "Tampered source")
    add_scan(db, case["id"], first["scan_id"])
    with sqlite3.connect(db) as connection:
        connection.execute("UPDATE file_observations SET sha256=?", ("e" * 64,))
    with pytest.raises(RuntimeError, match="unverified"):
        export_investigation(db, case["id"], tmp_path / "must-not-exist")


def test_export_verification_detects_manifest_replacement(tmp_path):
    db = _database(tmp_path)
    first, _ = _two_scans(db)
    case = create_investigation(db, "Manifest tampering")
    add_scan(db, case["id"], first["scan_id"])
    destination = tmp_path / "case-export"
    export_investigation(db, case["id"], destination)
    (destination / "manifest.json").write_text("{}", encoding="utf-8")
    assert verify_export(destination)["valid"] is False


def test_cli_case_lifecycle_and_verification(tmp_path, capsys):
    from forace.cli import main

    db = tmp_path / "cli.db"
    initialize_database(db)
    ensure_observation_schema(db)
    assert main(["case-create", "--title", "CLI investigation", "--db", str(db)]) == 0
    created = json.loads(capsys.readouterr().out)
    case_id = created["id"]
    assert main(["case-note", case_id, "--note", "CLI note", "--db", str(db)]) == 0
    capsys.readouterr()
    assert main(["verify-case", case_id, "--db", str(db)]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["valid"] is True


def test_dashboard_routes_investigations_to_v3_workspace():
    dashboard_path = Path(__file__).resolve().parents[1] / "dashboard.py"
    tree = ast.parse(dashboard_path.read_text(encoding="utf-8"))
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
    routes = [
        node for node in ast.walk(main)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "page"
        and any(isinstance(value, ast.Constant) and value.value == "Investigations"
                for value in node.test.comparators)
    ]
    assert len(routes) == 1
    assert any(
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Call)
        and isinstance(statement.value.func, ast.Name)
        and statement.value.func.id == "render_investigations"
        and len(statement.value.args) == 1
        and isinstance(statement.value.args[0], ast.Name)
        and statement.value.args[0].id == "db_path"
        for statement in routes[0].body
    )


def test_v3_schema_migration_preserves_existing_v2_evidence(tmp_path):
    db = tmp_path / "v2-existing.db"
    initialize_database(db)
    ensure_observation_schema(db)
    first, _ = _two_scans(db)
    with sqlite3.connect(db) as connection:
        before_version = connection.execute("PRAGMA user_version").fetchone()[0]
        before_scans = connection.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
        before_observations = connection.execute("SELECT COUNT(*) FROM file_observations").fetchone()[0]
        before_findings = connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    assert before_version == 4

    ensure_investigation_schema(db)
    ensure_investigation_schema(db)  # Migration must be safe to repeat.
    ensure_observation_schema(db)  # V2 helpers must not downgrade a V3 database.

    with sqlite3.connect(db) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigations'"
        ).fetchone() is not None
        assert connection.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == before_scans
        assert connection.execute("SELECT COUNT(*) FROM file_observations").fetchone()[0] == before_observations
        assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == before_findings
        assert connection.execute("SELECT id FROM scan_runs ORDER BY id").fetchall() == [(first["scan_id"],), (first["scan_id"] + 1,)]


def test_failed_later_scan_does_not_create_false_deletion(tmp_path):
    db = _database(tmp_path)
    first = record_scan(
        db, _scan("a" * 64), trigger="manual", mode="smart", findings_count=0,
        started_at_utc="2026-01-01T10:00:00+00:00",
        completed_at_utc="2026-01-01T10:00:01+00:00",
    )
    failed = record_failed_scan(
        db, trigger="reconciliation", mode="smart",
        error_message="Synthetic scan failure",
    )
    result = compare_scans(db, first["scan_id"], failed["scan_id"])
    assert not any(row["change"] == "deleted" for row in result["changes"])
    assert any(row["classification"] == "unknown" for row in result["observation_gaps"])


def test_finding_must_belong_to_a_scan_associated_with_the_case(tmp_path):
    db = _database(tmp_path)
    first, _ = _two_scans(db)
    case = create_investigation(db, "Finding provenance")
    with sqlite3.connect(db) as connection:
        finding_id = connection.execute("SELECT id FROM findings").fetchone()[0]
    with pytest.raises(ValueError, match="associate that scan"):
        add_finding(db, case["id"], finding_id)
    add_scan(db, case["id"], first["scan_id"])
    add_finding(db, case["id"], finding_id)
    assert verify_investigations(db)["valid"] is True


def test_investigations_dashboard_checks_schema_without_mutating_database(tmp_path):
    from forace.dashboard_investigations import _v3_schema_status

    db = tmp_path / "dashboard-readonly.db"
    initialize_database(db)
    ensure_observation_schema(db)
    with sqlite3.connect(db) as connection:
        before = connection.execute("PRAGMA user_version").fetchone()[0]
    ready, message = _v3_schema_status(db)
    assert ready is False
    assert "case-list" in message
    with sqlite3.connect(db) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == before
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigations'"
        ).fetchone() is None
    ensure_investigation_schema(db)
    ready, message = _v3_schema_status(db)
    assert ready is True
    assert message == "ready"
