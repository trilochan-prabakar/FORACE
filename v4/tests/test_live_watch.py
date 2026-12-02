import json
import platform

import pytest

from forace_v4.cli import _watch
from forace_v4.ledger import verify_ledger


@pytest.mark.skipif(platform.system() != "Linux", reason="live inotify is Linux-only")
def test_live_watch_writes_a_verifiable_session_ledger(tmp_path):
    root = tmp_path / "lab"
    root.mkdir()
    (root / "baseline.txt").write_text("baseline")
    ledger = tmp_path / "watch.jsonl"

    assert _watch(str(root), 0.05, str(ledger)) == 0
    assert verify_ledger(ledger)["valid"]
    records = [json.loads(line)["payload"] for line in ledger.read_text().splitlines()]
    session = next(item for item in records if item["record_type"] == "watch_session")
    assert session["collector"] == "linux-inotify-recursive"
    assert session["pre_scan_errors"] == 0
    assert session["post_scan_errors"] == 0
