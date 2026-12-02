import json

from forace_v4.cli import _simulate_telemetry
from forace_v4.ledger import verify_ledger


def test_simulation_cli_writes_verifiable_loss_ledger(tmp_path):
    output = tmp_path / "sim.jsonl"
    assert _simulate_telemetry(40, 4, 10, 3, str(output)) == 0
    assert verify_ledger(output)["valid"]
    records = [json.loads(line)["payload"] for line in output.read_text().splitlines()]
    summary = records[0]
    assert summary["record_type"] == "telemetry_simulation"
    assert summary["dropped_count"] > 0
    assert any(item["record_type"] == "collector_interval" for item in records)
