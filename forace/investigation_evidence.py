"""Verifiable, portable investigation exports for FORACE V3."""
import csv
import hashlib
import html
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from forace.investigation_analysis import build_timeline, compare_case_scans
from forace.investigations import get_investigation, verify_investigations
from forace.observations import verify_observation_history
from forace.store import verify_audit_chain


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_case_evidence(db_path, investigation_id):
    """Verify the source records before allowing them into an export."""
    audit = verify_audit_chain(db_path)
    observations = verify_observation_history(db_path)
    investigations = verify_investigations(db_path)
    problems = []
    for name, result in (
        ("audit_chain", audit), ("observations", observations),
        ("investigations", investigations),
    ):
        if result["status"] not in {"valid", "empty"}:
            problems.append(f"{name}: {result['message']}")
    try:
        case = get_investigation(db_path, investigation_id)
        scan_ids = {row["id"] for row in case["scans"]}
        for finding in case["findings"]:
            if finding["scan_id"] is not None and finding["scan_id"] not in scan_ids:
                problems.append(
                    f"finding {finding['id']} references scan {finding['scan_id']} "
                    "which is not included in this investigation"
                )
    except (OSError, ValueError) as error:
        case = None
        problems.append(str(error))
    return {
        "status": "valid" if not problems else "invalid",
        "valid": not problems,
        "audit_chain": audit,
        "observations": observations,
        "investigations": investigations,
        "problems": problems,
        "case": case,
    }


def _event_csv(path, events):
    columns = [
        "timestamp_utc", "event_type", "scan_id", "finding_id", "file_path",
        "change", "change_type", "rule_id", "severity", "attack_id",
        "description", "reason", "changed_fields", "before", "after",
    ]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for event in events:
            row = dict(event)
            for key in ("changed_fields", "before", "after"):
                if key in row and row[key] is not None:
                    row[key] = _canonical(row[key])
            writer.writerow(row)


def _render_html(case, timeline, comparisons, verification):
    rows = []
    for event in timeline["events"]:
        description = event.get("description") or event.get("reason") or ""
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(event["timestamp_utc"]),
                html.escape(event["event_type"]),
                html.escape(str(event.get("scan_id", ""))),
                html.escape(str(event.get("file_path", ""))),
                html.escape(str(description)),
            )
        )
    status = "VERIFIED" if verification["valid"] else "INVALID / INCOMPLETE"
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>FORACE Investigation — {title}</title>
<style>
body{{font:15px/1.55 system-ui,sans-serif;max-width:1100px;margin:40px auto;padding:0 20px;color:#172033}}
h1,h2{{color:#102a43}} .meta{{background:#f2f6fa;padding:16px;border-radius:8px}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{text-align:left;padding:9px;border-bottom:1px solid #d9e2ec;vertical-align:top}}
th{{background:#f2f6fa}} code{{overflow-wrap:anywhere}} .notice{{padding:12px;border-left:4px solid #64748b;background:#f8fafc}}
</style></head><body>
<h1>FORACE Investigation Report</h1><div class="meta"><h2>{title}</h2>
<p><b>Case ID:</b> <code>{case_id}</code><br><b>Status:</b> {case_status}<br>
<b>Evidence verification:</b> {verification_status}<br><b>Scans:</b> {scan_count} · <b>Findings:</b> {finding_count}</p>
<p>{description}</p></div>
<h2>Chronological evidence timeline</h2>
<table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Scan</th><th>Path</th><th>Details</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>Adjacent scan comparisons</h2><p>{comparison_count} comparisons included. See case.json for structured change and gap details.</p>
<h2>Verification and limitations</h2><p class="notice">{verification_status}. This package verifies its listed file hashes against the included manifest and detached manifest digest. The detached digest must be retained independently to detect replacement of both the manifest and its files.</p>
<ul><li>Only recorded point-in-time observations are represented.</li><li>Exact change times between scans are unknown.</li><li>Scanner errors are reported as evidence gaps, not confirmed deletions.</li><li>The local audit chain has no built-in external trust anchor. Optional detached SHA-256 checkpoints can anchor an audit-chain prefix only when retained separately from the database; they are not digital signatures or trusted timestamps.</li></ul>
</body></html>""".format(
        title=html.escape(case["title"]), case_id=html.escape(case["id"]),
        case_status=html.escape(case["status"]),
        verification_status=html.escape(status),
        scan_count=timeline["scan_count"], finding_count=timeline["finding_count"],
        description=html.escape(case["description"]),
        rows="".join(rows), comparison_count=len(comparisons),
    )


def export_investigation(db_path, investigation_id, output_dir):
    """Create JSON, HTML and CSV artifacts plus a hash manifest and detached digest."""
    verification = verify_case_evidence(db_path, investigation_id)
    if not verification["valid"]:
        raise RuntimeError(
            "Refusing to export unverified investigation evidence: "
            + "; ".join(verification["problems"])
        )
    case = verification["case"]
    timeline = build_timeline(db_path, investigation_id)
    comparisons = compare_case_scans(db_path, investigation_id)
    payload = {
        "format": "FORACE-INVESTIGATION",
        "format_version": 1,
        "investigation": case,
        "timeline": timeline,
        "comparisons": comparisons,
        "verification": {
            "status": "valid",
            "audit_chain": verification["audit_chain"],
            "observations": verification["observations"],
            "investigations": verification["investigations"],
        },
    }
    destination = Path(output_dir)
    if destination.is_symlink():
        raise ValueError("Export destination must not be a symbolic link")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and (not destination.is_dir() or any(destination.iterdir())):
        raise FileExistsError("Export destination must be a new or empty directory")
    destination.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".forace-export-", dir=destination.parent))
    try:
        (temporary / "case.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (temporary / "report.html").write_text(
            _render_html(case, timeline, comparisons, verification), encoding="utf-8"
        )
        _event_csv(temporary / "timeline.csv", timeline["events"])
        files = {}
        for name in ("case.json", "report.html", "timeline.csv"):
            files[name] = {"sha256": _sha256(temporary / name),
                           "size_bytes": (temporary / name).stat().st_size}
        manifest = {
            "format": "FORACE-EXPORT-MANIFEST",
            "format_version": 1,
            "investigation_id": investigation_id,
            "files": files,
            "verification_status": "valid",
        }
        manifest_path = temporary / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        detached = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        (temporary / "manifest.sha256").write_text(
            detached + "  manifest.json\n", encoding="ascii"
        )
        if destination.exists():
            destination.rmdir()
        os.replace(temporary, destination)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return {
        "status": "exported", "output_dir": str(destination),
        "files": sorted(p.name for p in destination.iterdir()),
        "manifest_sha256": detached,
        "note": "Retain manifest.sha256 independently; the package is not digitally signed.",
    }


def verify_export(output_dir):
    """Verify exported file hashes and the detached manifest digest."""
    directory = Path(output_dir)
    manifest_path = directory / "manifest.json"
    detached_path = directory / "manifest.sha256"
    if (directory.is_symlink() or manifest_path.is_symlink() or detached_path.is_symlink()
            or not directory.is_dir() or not manifest_path.is_file() or not detached_path.is_file()):
        return {"status": "invalid", "valid": False,
                "message": "Export directory, manifest.json, or manifest.sha256 is missing"}
    try:
        detached_text = detached_path.read_text(encoding="ascii")
        if re.fullmatch(r"[0-9a-f]{64}  manifest\.json\n?", detached_text) is None:
            return {"status": "invalid", "valid": False,
                    "message": "Detached manifest digest is malformed"}
        expected_manifest = detached_text[:64]
        actual_manifest = _sha256(manifest_path)
        if expected_manifest != actual_manifest:
            return {"status": "invalid", "valid": False,
                    "message": "Detached manifest SHA-256 mismatch"}
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            return {"status": "invalid", "valid": False, "message": "Manifest must be a JSON object"}
        if manifest.get("format") != "FORACE-EXPORT-MANIFEST" or manifest.get("format_version") != 1:
            return {"status": "invalid", "valid": False,
                    "message": "Unsupported export manifest format"}
        results = {}
        expected_names = {"case.json", "report.html", "timeline.csv"}
        file_entries = manifest.get("files", {})
        if not isinstance(file_entries, dict) or set(file_entries) != expected_names:
            return {"status": "invalid", "valid": False,
                    "message": "Manifest file list is incomplete or contains unsupported paths"}
        for name, metadata in file_entries.items():
            if not isinstance(metadata, dict):
                return {"status": "invalid", "valid": False, "message": "Malformed file metadata"}
            digest_value = metadata.get("sha256")
            size_value = metadata.get("size_bytes")
            if (not isinstance(digest_value, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest_value) is None
                    or type(size_value) is not int or size_value < 0):
                return {"status": "invalid", "valid": False,
                        "message": f"Malformed size or SHA-256 metadata for {name}"}
            if Path(name).name != name:
                return {"status": "invalid", "valid": False,
                        "message": "Manifest contains an unsafe file path"}
            path = directory / name
            if path.is_symlink():
                results[name] = {"status": "invalid", "reason": "symbolic link is not allowed"}
                continue
            if not path.is_file():
                results[name] = {"status": "missing"}
                continue
            digest = _sha256(path)
            size = path.stat().st_size
            results[name] = {
                "status": "valid" if digest == metadata.get("sha256")
                and size == metadata.get("size_bytes") else "invalid",
                "sha256": digest, "size_bytes": size,
            }
        valid = bool(results) and all(item["status"] == "valid" for item in results.values())
        return {
            "status": "valid" if valid else "invalid", "valid": valid,
            "manifest_sha256": actual_manifest, "files": results,
            "message": "All exported files match the detached manifest" if valid
            else "One or more exported files are missing or have changed",
        }
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        return {"status": "error", "valid": False, "message": str(error)}
