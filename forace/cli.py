"""Command-line interface for FORACE integrity monitoring and investigations."""
import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from forace.auth import generate_key, load_authenticated_baseline, load_key, sign_baseline
from forace.checkpoints import create_audit_checkpoint, verify_audit_checkpoint
from forace.baseline import create_baseline, save_baseline
from forace.detection import compare_scans as compare_baseline_scans
from forace.monitor import IntegrityMonitor
from forace.monitor_status import clear_monitor_status, write_monitor_status
from forace.paths import (
    DEFAULT_BASELINE_PATH, DEFAULT_KEY_PATH, default_database_path, project_path,
)
from forace.recovery import establish_recovery_baseline
from forace.scanner import scan_directory
from forace.store import append_audit_record, get_connection, initialize_database, verify_audit_chain
from forace.observations import ensure_observation_schema, load_scan_history, verify_observation_history
from forace.investigations import (
    add_finding, add_note, add_scan, create_investigation, ensure_investigation_schema,
    get_investigation, list_investigations, update_investigation, verify_investigations,
)
from forace.investigation_analysis import build_timeline, compare_scans
from forace.investigation_evidence import export_investigation, verify_case_evidence, verify_export


def _add_storage_arguments(parser):
    parser.add_argument("--baseline", default=DEFAULT_BASELINE_PATH, help="Baseline JSON path")
    parser.add_argument("--key", default=DEFAULT_KEY_PATH, help="Owner-only HMAC key path")
    parser.add_argument("--signature", help="Detached baseline signature path (default: <baseline>.hmac)")
    parser.add_argument("--db", help="SQLite database path (default: data/forace.db)")


def _parser():
    parser = argparse.ArgumentParser(prog="python -m forace", description="FORACE sandbox integrity and investigation framework")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="Create and authenticate a lab baseline")
    init.add_argument("folder", help="Controlled sandbox directory (normally lab/)")
    _add_storage_arguments(init)
    init.add_argument("--approve-update", action="store_true", help="Explicitly replace and re-authenticate an existing baseline")

    rebaseline = commands.add_parser("rebaseline", help="Review the lab and establish a new trust anchor at separate recovery paths")
    rebaseline.add_argument("folder", nargs="?", default="lab", help="Controlled sandbox directory")
    rebaseline.add_argument("--source-baseline", default="data/baseline.json")
    rebaseline.add_argument("--source-signature", default="data/baseline.json.hmac")
    rebaseline.add_argument("--recovery-dir", default="data/recovery")
    rebaseline.add_argument("--bundle-name", default="new-trust-anchor")

    verify = commands.add_parser("verify", help="Authenticate baseline and compare current lab state")
    verify.add_argument("--lab", default="lab")
    verify.add_argument("--mode", choices=("smart", "hash-only"), default="smart")
    _add_storage_arguments(verify)

    watch = commands.add_parser("watch", help="Watch lab and periodically reconcile it")
    watch.add_argument("--lab", default="lab")
    watch.add_argument("--mode", choices=("smart", "hash-only"), default="smart")
    watch.add_argument("--debounce", type=float, default=0.5)
    watch.add_argument("--interval", type=float, default=30.0)
    _add_storage_arguments(watch)

    verify_log = commands.add_parser("verify-log", help="Read-only verification of the SQLite audit chain")
    _add_storage_arguments(verify_log)
    checkpoint = commands.add_parser("checkpoint-audit", help="Create a detached checkpoint of the current audit-chain head")
    checkpoint.add_argument("--output", required=True, help="Checkpoint file; retain it separately from the database")
    checkpoint.add_argument("--db", help="SQLite database path (default: data/forace.db)")
    verify_checkpoint = commands.add_parser("verify-audit-checkpoint", help="Verify the database against a separately retained audit checkpoint")
    verify_checkpoint.add_argument("--checkpoint", required=True, help="Previously retained checkpoint file")
    verify_checkpoint.add_argument("--db", help="SQLite database path (default: data/forace.db)")
    report = commands.add_parser("report", help="Print findings stored in SQLite as JSON")
    _add_storage_arguments(report)
    history = commands.add_parser("history", help="Show recorded scan history and evidence verification")
    history.add_argument("--limit", type=int, default=50)
    _add_storage_arguments(history)
    evidence = commands.add_parser("verify-evidence", help="Verify scan observation manifests")
    _add_storage_arguments(evidence)

    case_create = commands.add_parser("case-create", help="Create an investigation case")
    case_create.add_argument("--title", required=True)
    case_create.add_argument("--description", default="")
    _add_storage_arguments(case_create)
    case_list = commands.add_parser("case-list", help="List investigation cases")
    case_list.add_argument("--limit", type=int, default=100)
    _add_storage_arguments(case_list)
    case_show = commands.add_parser("case-show", help="Show one investigation case")
    case_show.add_argument("case_id")
    _add_storage_arguments(case_show)
    case_scan = commands.add_parser("case-add-scan", help="Associate a recorded scan with a case")
    case_scan.add_argument("case_id")
    case_scan.add_argument("scan_id", type=int)
    _add_storage_arguments(case_scan)
    case_finding = commands.add_parser("case-add-finding", help="Associate a stored finding with a case")
    case_finding.add_argument("case_id")
    case_finding.add_argument("finding_id", type=int)
    _add_storage_arguments(case_finding)
    case_note = commands.add_parser("case-note", help="Append an analyst note to a case")
    case_note.add_argument("case_id")
    case_note.add_argument("--note", required=True)
    _add_storage_arguments(case_note)
    case_update = commands.add_parser("case-update", help="Update case metadata or status")
    case_update.add_argument("case_id")
    case_update.add_argument("--title")
    case_update.add_argument("--description")
    case_update.add_argument("--status", choices=("open", "closed"))
    _add_storage_arguments(case_update)
    timeline = commands.add_parser("timeline", help="Build the chronological evidence timeline for a case")
    timeline.add_argument("case_id")
    _add_storage_arguments(timeline)
    compare = commands.add_parser("compare-scans", help="Compare two ordered point-in-time scans")
    compare.add_argument("before_scan_id", type=int)
    compare.add_argument("after_scan_id", type=int)
    _add_storage_arguments(compare)
    verify_case = commands.add_parser("verify-case", help="Verify case records and their source evidence")
    verify_case.add_argument("case_id")
    _add_storage_arguments(verify_case)
    export_case = commands.add_parser("export-case", help="Export a verified case as JSON, HTML and CSV")
    export_case.add_argument("case_id")
    export_case.add_argument("--output-dir", required=True)
    _add_storage_arguments(export_case)
    verify_export_cmd = commands.add_parser("verify-export", help="Verify a previously exported case package")
    verify_export_cmd.add_argument("directory")
    return parser


def _require_lab_directory(path):
    root = Path(path).resolve()
    if root.name != "lab" or not root.is_dir():
        raise ValueError("The configured monitor root must be an existing controlled directory named lab")
    return root


def _ensure_v3(db_path):
    ensure_observation_schema(db_path)
    ensure_investigation_schema(db_path)


def _initialize(args):
    db_path = Path(args.db)
    if db_path.is_symlink():
        raise ValueError("SQLite database path must not be a symbolic link")
    if db_path.exists():
        chain = verify_audit_chain(db_path)
        if chain["status"] not in {"empty", "valid"}:
            raise RuntimeError(f"Refusing to update baseline with an invalid audit log: {chain['message']}")
    root = _require_lab_directory(args.folder)
    baseline_path, key_path = Path(args.baseline), Path(args.key)
    signature_path = Path(args.signature) if args.signature else Path(f"{baseline_path}.hmac")
    exists = any(path.exists() or path.is_symlink() for path in (baseline_path, signature_path))
    if exists and not args.approve_update:
        raise FileExistsError("Baseline or signature exists; pass --approve-update only when deliberately re-baselining")
    baseline = create_baseline(root)
    if key_path.exists() or key_path.is_symlink():
        load_key(key_path)
    else:
        generate_key(key_path)
    save_baseline(baseline, baseline_path, approve_update=args.approve_update)
    sign_baseline(baseline_path, key_path, signature_path, approve_replace=args.approve_update)
    initialize_database(args.db)
    ensure_observation_schema(args.db)
    ensure_investigation_schema(args.db)
    chain = verify_audit_chain(args.db)
    if chain["status"] not in {"empty", "valid"}:
        raise RuntimeError(f"Refusing to append to invalid audit log: {chain['message']}")
    append_audit_record(args.db, "baseline_initialized", {
        "root_directory": str(root),
        "sha256": hashlib.sha256(baseline_path.read_bytes()).hexdigest(),
    })
    print(f"Baseline authenticated: {baseline_path}")
    print(f"HMAC key: {key_path} (permissions 0600)")
    return 0


def _verify(args):
    audit = verify_audit_chain(args.db)
    if audit["status"] not in {"valid", "empty"}:
        raise RuntimeError(f"Audit verification failed: {audit['message']}")
    root = _require_lab_directory(args.lab)
    signature_path = args.signature or f"{args.baseline}.hmac"
    baseline = load_authenticated_baseline(args.baseline, args.key, signature_path)
    if Path(baseline["root_directory"]).resolve() != root:
        raise ValueError("Authenticated baseline root does not match --lab")
    current = scan_directory(root)
    findings = compare_baseline_scans(baseline, current, mode=args.mode)
    print(json.dumps({"mode": args.mode, "findings": findings, "scan_errors": current["errors"], "audit": audit}, indent=2))
    if current["errors"]:
        return 3
    return 2 if findings else 0


def _rebaseline(args):
    establish_recovery_baseline(
        args.folder, args.source_baseline, args.source_signature,
        Path(args.recovery_dir), args.bundle_name,
    )
    return 0


def _watch(args):
    root = _require_lab_directory(args.lab)
    signature_path = args.signature or f"{args.baseline}.hmac"
    monitor = IntegrityMonitor(root, args.baseline, args.key, signature_path, args.db,
                               mode=args.mode, debounce_seconds=args.debounce,
                               reconcile_interval=args.interval)
    status_path = project_path("data/monitor_status.json")
    monitor.start()
    print(f"Monitoring {root} in {args.mode} mode. Press Ctrl+C to stop.")
    try:
        while True:
            write_monitor_status(status_path, root=root, mode=args.mode, last_error=monitor.last_error)
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("Stopping FORACE...")
    finally:
        try:
            monitor.stop()
        finally:
            clear_monitor_status(status_path, pid=os.getpid())
    print("Monitor stopped gracefully.")
    return 0


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    database_commands = {
        "init", "verify", "watch", "verify-log", "checkpoint-audit", "verify-audit-checkpoint", "report", "history", "verify-evidence",
        "case-create", "case-list", "case-show", "case-add-scan", "case-add-finding",
        "case-note", "case-update", "timeline", "compare-scans", "verify-case", "export-case",
    }
    if args.command in database_commands and getattr(args, "db", None) is None:
        try:
            args.db = str(default_database_path())
        except ValueError as error:
            parser.error(str(error))
    for name in ("folder", "lab", "baseline", "key", "signature", "db",
                 "source_baseline", "source_signature", "recovery_dir", "output_dir", "output", "checkpoint"):
        value = getattr(args, name, None)
        if value is not None:
            setattr(args, name, str(project_path(value)))
    if args.command == "verify-export":
        args.directory = str(project_path(args.directory))
    try:
        if args.command == "init":
            return _initialize(args)
        if args.command == "rebaseline":
            return _rebaseline(args)
        if args.command == "verify":
            return _verify(args)
        if args.command == "watch":
            return _watch(args)
        if args.command == "verify-log":
            result = verify_audit_chain(args.db)
            print(json.dumps(result, indent=2))
            return 0 if result["status"] in {"valid", "empty"} else 1
        if args.command == "report":
            connection = get_connection(args.db)
            try:
                findings = [dict(row) for row in connection.execute("SELECT * FROM findings ORDER BY id")]
            finally:
                connection.close()
            print(json.dumps(findings, indent=2))
            return 0
        if args.command == "history":
            result = load_scan_history(args.db, args.limit)
            result["evidence_verification"] = verify_observation_history(args.db)
            print(json.dumps(result, indent=2))
            return 0 if result["status"] in {"available", "unavailable"} else 1
        if args.command == "verify-evidence":
            result = verify_observation_history(args.db)
            print(json.dumps(result, indent=2))
            return 0 if result["status"] in {"valid", "empty"} else 1

        if args.command == "checkpoint-audit":
            result = create_audit_checkpoint(args.db, args.output)
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "verify-audit-checkpoint":
            result = verify_audit_checkpoint(args.db, args.checkpoint)
            print(json.dumps(result, indent=2))
            return 0 if result.get("valid") else 1

        _ensure_v3(args.db)
        if args.command == "case-create":
            result = create_investigation(args.db, args.title, args.description)
        elif args.command == "case-list":
            result = list_investigations(args.db, args.limit)
        elif args.command == "case-show":
            result = get_investigation(args.db, args.case_id)
        elif args.command == "case-add-scan":
            result = add_scan(args.db, args.case_id, args.scan_id)
        elif args.command == "case-add-finding":
            result = add_finding(args.db, args.case_id, args.finding_id)
        elif args.command == "case-note":
            result = add_note(args.db, args.case_id, args.note)
        elif args.command == "case-update":
            result = update_investigation(
                args.db, args.case_id, title=args.title,
                description=args.description, status=args.status,
            )
        elif args.command == "timeline":
            result = build_timeline(args.db, args.case_id)
        elif args.command == "compare-scans":
            result = compare_scans(args.db, args.before_scan_id, args.after_scan_id)
        elif args.command == "verify-case":
            result = verify_case_evidence(args.db, args.case_id)
        elif args.command == "export-case":
            result = export_investigation(args.db, args.case_id, args.output_dir)
        elif args.command == "verify-export":
            result = verify_export(args.directory)
        else:
            parser.error("Unknown command")
            return 2
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        if args.command in {"verify-case", "verify-export"}:
            return 0 if result.get("valid") else 1
        return 0
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
        print(f"FORACE: {error}", file=sys.stderr)
        return 1
