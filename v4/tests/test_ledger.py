import json

from forace_v4.ledger import append_record, verify_ledger


def test_hash_chain_round_trip(tmp_path):
    path = tmp_path / "ledger.jsonl"
    append_record(path, {"event": "baseline", "count": 1})
    append_record(path, {"event": "gap", "reason": "queue_overflow"})
    result = verify_ledger(path)
    assert result["valid"] is True
    assert result["records"] == 2


def test_tampering_is_detected(tmp_path):
    path = tmp_path / "ledger.jsonl"
    append_record(path, {"event": "finding"})
    envelope = json.loads(path.read_text())
    envelope["payload"]["event"] = "rewritten"
    path.write_text(json.dumps(envelope) + "\n")
    result = verify_ledger(path)
    assert result["valid"] is False


def test_invalid_ledger_cannot_be_extended(tmp_path):
    path = tmp_path / "ledger.jsonl"
    path.write_text("not-json\n")
    try:
        append_record(path, {"event": "should-not-append"})
    except ValueError:
        pass
    else:
        raise AssertionError("append must refuse an invalid ledger")


def test_non_object_json_record_is_rejected(tmp_path):
    path = tmp_path / "ledger.jsonl"
    path.write_text("[]\\n")
    result = verify_ledger(path)
    assert result["valid"] is False
    assert "invalid record" in result["error"]


def test_non_object_payload_is_rejected(tmp_path):
    path = tmp_path / "ledger.jsonl"
    path.write_text('{"previous_hash":"' + "0" * 64 + '","payload":[],"record_hash":"' + "0" * 64 + '"}\\n')
    result = verify_ledger(path)
    assert result["valid"] is False


def test_non_object_payload_cannot_be_appended(tmp_path):
    path = tmp_path / "ledger.jsonl"
    try:
        append_record(path, ["not", "an", "object"])
    except TypeError:
        pass
    else:
        raise AssertionError("non-object payload must be rejected")
