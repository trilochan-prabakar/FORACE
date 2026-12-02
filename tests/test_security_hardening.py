import os
import sqlite3

import pytest

from forace.auth import generate_key, load_authenticated_baseline, sign_baseline
from forace.checkpoints import create_audit_checkpoint, verify_audit_checkpoint
from forace.store import append_audit_record, calculate_record_hash, initialize_database
from forace import scanner


def test_baseline_and_signature_symlinks_are_rejected(tmp_path):
    lab_baseline = tmp_path / "baseline.json"
    lab_baseline.write_text("{}")
    key = tmp_path / "baseline.key"
    generate_key(key)
    baseline_link = tmp_path / "baseline-link.json"
    baseline_link.symlink_to(lab_baseline)
    signature = tmp_path / "signature"
    signature.write_bytes(b"0" * 64 + b"\n")
    with pytest.raises(OSError):
        load_authenticated_baseline(baseline_link, key, signature)

    signature_link = tmp_path / "signature-link"
    signature_link.symlink_to(signature)
    with pytest.raises(OSError):
        load_authenticated_baseline(lab_baseline, key, signature_link)
    with pytest.raises(OSError):
        sign_baseline(baseline_link, key, tmp_path / "new-signature")


def test_scanner_snapshot_memory_is_bounded_if_file_grows_during_read(tmp_path, monkeypatch):
    lab = tmp_path / "lab"
    lab.mkdir()
    target = lab / "growing.txt"
    target.write_bytes(b"x")
    original_read = os.read
    original_bytearray = bytearray
    max_snapshot = {"size": 0}
    class TrackingBytearray(original_bytearray):
        def extend(self, value):
            super().extend(value)
            max_snapshot["size"] = max(max_snapshot["size"], len(self))

    monkeypatch.setattr(scanner, "bytearray", TrackingBytearray, raising=False)
    injected = {"done": False}

    def growing_read(fd, count):
        if not injected["done"]:
            injected["done"] = True
            append_fd = os.open(target, os.O_WRONLY | os.O_APPEND)
            try:
                os.write(append_fd, b"y" * (scanner.MAX_SNAPSHOT_SIZE + 1024))
            finally:
                os.close(append_fd)
        return original_read(fd, count)

    monkeypatch.setattr(scanner.os, "read", growing_read)
    result = scanner.scan_directory(lab)
    assert "growing.txt" in result["errors"]
    assert max_snapshot["size"] <= scanner.MAX_SNAPSHOT_SIZE


def test_audit_checkpoint_verifies_prefix_after_new_records(tmp_path):
    db = tmp_path / "state.db"
    checkpoint = tmp_path / "audit-checkpoint.json"
    initialize_database(db)
    append_audit_record(db, "test_event", {"value": "first"})
    created = create_audit_checkpoint(db, checkpoint)
    assert created["record_count"] == 1
    append_audit_record(db, "test_event", {"value": "second"})
    result = verify_audit_checkpoint(db, checkpoint)
    assert result["valid"] is True
    assert result["checkpoint_record_count"] == 1
    assert result["current_record_count"] == 2


def test_audit_checkpoint_detects_rebuilt_database_prefix(tmp_path):
    db = tmp_path / "state.db"
    checkpoint = tmp_path / "audit-checkpoint.json"
    initialize_database(db)
    append_audit_record(db, "test_event", {"value": "original"})
    create_audit_checkpoint(db, checkpoint)

    with sqlite3.connect(db) as connection:
        row = connection.execute(
            "SELECT id,timestamp_utc,event_type,record_data,previous_hash FROM audit_log WHERE id=1"
        ).fetchone()
        record_id, timestamp, event_type, _, previous_hash = row
        changed_data = '{"value":"rewritten"}'
        changed_hash = calculate_record_hash(
            record_id, timestamp, event_type, changed_data, previous_hash
        )
        connection.execute(
            "UPDATE audit_log SET record_data=?,record_hash=? WHERE id=1",
            (changed_data, changed_hash),
        )

    # The attacker has rebuilt a self-consistent one-record chain. The
    # independently retained checkpoint still detects the changed prefix.
    result = verify_audit_checkpoint(db, checkpoint)
    assert result["audit"]["status"] == "valid"
    assert result["valid"] is False
    assert "does not match" in result["message"]


def test_audit_checkpoint_refuses_overwrite_and_symlink(tmp_path):
    db = tmp_path / "state.db"
    initialize_database(db)
    checkpoint = tmp_path / "checkpoint.json"
    create_audit_checkpoint(db, checkpoint)
    with pytest.raises(FileExistsError):
        create_audit_checkpoint(db, checkpoint)

    target = tmp_path / "target.json"
    target.write_text("{}")
    link = tmp_path / "linked-checkpoint.json"
    link.symlink_to(target)
    result = verify_audit_checkpoint(db, link)
    assert result["valid"] is False

def test_export_rejects_trailing_data_after_detached_digest(tmp_path):
    from forace.investigation_evidence import export_investigation, verify_export
    from forace.investigations import create_investigation, ensure_investigation_schema
    from forace.observations import ensure_observation_schema
    from forace.store import initialize_database

    db = tmp_path / "export.db"
    initialize_database(db)
    ensure_observation_schema(db)
    ensure_investigation_schema(db)
    case = create_investigation(db, "Detached digest validation")
    output = tmp_path / "export"
    export_investigation(db, case["id"], output)
    digest_file = output / "manifest.sha256"
    digest_file.write_text(digest_file.read_text(encoding="ascii") + "attacker-controlled\n", encoding="ascii")
    result = verify_export(output)
    assert result["valid"] is False
    assert "malformed" in result["message"].lower()


def test_audit_checkpoint_cli_round_trip(tmp_path, capsys):
    from forace.cli import main

    db = tmp_path / "cli.db"
    checkpoint = tmp_path / "retained-checkpoint.json"
    initialize_database(db)
    append_audit_record(db, "cli_test", {"ok": True})
    assert main(["checkpoint-audit", "--db", str(db), "--output", str(checkpoint)]) == 0
    assert '"status": "created"' in capsys.readouterr().out
    assert main(["verify-audit-checkpoint", "--db", str(db), "--checkpoint", str(checkpoint)]) == 0
    assert '"valid": true' in capsys.readouterr().out

def test_export_html_documents_detached_audit_checkpoint_limitations(tmp_path):
    from forace.investigation_evidence import export_investigation
    from forace.investigations import create_investigation, ensure_investigation_schema
    from forace.observations import ensure_observation_schema

    db = tmp_path / "html-report.db"
    initialize_database(db)
    ensure_observation_schema(db)
    ensure_investigation_schema(db)
    case = create_investigation(db, "HTML checkpoint limitation wording")

    output = tmp_path / "html-report"
    export_investigation(db, case["id"], output)
    report = (output / "report.html").read_text(encoding="utf-8")

    assert (
        "Optional detached SHA-256 checkpoints can anchor an audit-chain prefix"
        in report
    )
    assert "retained separately from the database" in report
    assert "not digital signatures or trusted timestamps" in report
    assert "The local audit chain has no external trust anchor." not in report
