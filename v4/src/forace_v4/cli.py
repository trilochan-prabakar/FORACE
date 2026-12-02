"""Command-line entry point for FORACE V4."""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from .classifier import classify
from .datasets import generate_scenarios
from .evaluation import compare_baselines, run_evaluation
from .inotify import IN_ATTRIB, IN_CREATE, IN_MODIFY, IN_ISDIR, IN_MOVED_TO, InotifyCollector
from .inventory import scan_tree
from .identity_probe import probe_identity_reuse
from .ledger import append_record, verify_ledger
from .models import CollectorInterval, CollectorStatus, EvidenceState, LossReason
from .reconcile import reconcile
from .scenarios import default_scenarios
from .telemetry import generate_event_stream, simulate_bounded_queue


def _demo(output: str) -> int:
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    for scenario in default_scenarios():
        observed = scenario.expected is EvidenceState.OBSERVED_MODIFIED
        classification = classify(
            scenario.before, scenario.after, scenario.interval,
            observed_change=observed, coverage_established=observed,
            event_class=scenario.event_class,
        )
        payload = {
            "scenario": scenario.name, "ground_truth": scenario.expected.value,
            "description": scenario.description, "classification": classification.to_dict(),
            "before": {"path": scenario.before.entry.path, "identity": scenario.before.identity.to_dict(),
                       "state": scenario.before.state.to_dict(), "observed_at": scenario.before.observed_at},
            "after": {"path": scenario.after.entry.path, "identity": scenario.after.identity.to_dict(),
                      "state": scenario.after.state.to_dict(), "observed_at": scenario.after.observed_at},
            "interval": None if scenario.interval is None else {
                "interval_id": scenario.interval.interval_id, "start": scenario.interval.start,
                "end": scenario.interval.end, "status": scenario.interval.status.value,
                "reason": scenario.interval.reason.value if scenario.interval.reason else None,
                "scope": scenario.interval.scope,
                "covered_event_classes": list(scenario.interval.covered_event_classes),
            },
        }
        append_record(target, payload)
    print(json.dumps({"ledger": str(target), "verification": verify_ledger(target)}, indent=2))
    return 0


def _scan(root: str) -> int:
    inventory = scan_tree(root)
    print(json.dumps({
        "root": inventory.root, "observation_count": len(inventory.observations),
        "error_count": len(inventory.errors),
        "observations": [{"path": item.entry.path, "identity": item.identity.to_dict(),
                          "state": item.state.to_dict(), "observed_at": item.observed_at}
                         for item in inventory.observations],
        "errors": [{"path": item.path, "error": item.error} for item in inventory.errors],
        "warning": "Live identity generation is best-effort; inspect generation before making continuity claims.",
    }, indent=2))
    return 0


def _watch(root: str, duration: float, output: str) -> int:
    if duration <= 0:
        raise ValueError("watch duration must be greater than zero")
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    event_rows = []
    observed_paths: set[str] = set()
    overflow_seen = False
    dynamic_directory_seen = False
    final_scan_activity_seen = False
    root_path = Path(root).absolute()
    with InotifyCollector(root_path) as collector:
        started = time.time()
        before = scan_tree(root)
        if before.errors:
            raise RuntimeError("baseline inventory is incomplete; refusing to start watch: " + str(before.errors[:5]))
        # The inventory scan is not an atomic filesystem snapshot. If activity
        # occurred while establishing the baseline, refuse this run rather
        # than claim a clean starting point.
        setup_events = []
        while True:
            batch = collector.read(timeout=0)
            if not batch:
                break
            setup_events.extend(batch)
            if len(setup_events) > 10000:
                raise RuntimeError("filesystem too active to establish a stable baseline; retry on a quiet lab tree")
        if setup_events:
            raise RuntimeError(
                "filesystem activity occurred during baseline capture; "
                "retry against a quiet controlled lab directory"
            )
        started = time.time()
        last_trusted_event = started
        watch_started = time.monotonic()
        while time.monotonic() - watch_started < duration:
            for event in collector.read(timeout=min(0.5, duration)):
                event_path = str(collector._paths.get(event.wd, root_path) / event.name) if event.name else str(collector._paths.get(event.wd, root_path))
                event_rows.append({
                    "wd": event.wd, "mask": event.mask, "cookie": event.cookie,
                    "name": event.name, "path": event_path, "observed_at": event.observed_at,
                    "event_class": event.event_class, "overflow": event.overflow,
                })
                if event.overflow:
                    overflow_seen = True
                if event.mask & IN_ISDIR and event.mask & (IN_CREATE | IN_MOVED_TO):
                    dynamic_directory_seen = True
                if not overflow_seen and not dynamic_directory_seen:
                    last_trusted_event = event.observed_at
                    if not (event.mask & IN_ISDIR) and event.mask & (IN_MODIFY | IN_ATTRIB):
                        observed_paths.add(event_path)
        # Keep the watch active during the closing inventory. Any events during
        # this non-atomic scan make the final evidence window uncertain.
        after = scan_tree(root)
        while True:
            batch = collector.read(timeout=0)
            if not batch:
                break
            final_scan_activity_seen = True
            for event in batch:
                event_path = str(collector._paths.get(event.wd, root_path) / event.name) if event.name else str(collector._paths.get(event.wd, root_path))
                event_rows.append({
                    "wd": event.wd, "mask": event.mask, "cookie": event.cookie,
                    "name": event.name, "path": event_path, "observed_at": event.observed_at,
                    "event_class": event.event_class, "overflow": event.overflow,
                    "during_final_scan": True,
                })
                if event.overflow:
                    overflow_seen = True
        watched_directories = collector.watched_directories
    completed_at = time.time()
    interval = None
    if overflow_seen or dynamic_directory_seen or final_scan_activity_seen:
        interval = CollectorInterval(
            interval_id=f"inotify-gap-{os.getpid()}-{int(started * 1000)}",
            start=last_trusted_event, end=max(completed_at, last_trusted_event),
            status=CollectorStatus.LOST if overflow_seen else CollectorStatus.UNKNOWN,
            reason=LossReason.QUEUE_OVERFLOW if overflow_seen else LossReason.UNKNOWN,
            source_id=f"inotify:{os.getpid()}", scope=str(root_path),
            covered_event_classes=("filesystem_state",),
            evidence_ref=("inotify:IN_Q_OVERFLOW; interval begins at last trusted event before loss detection (or watch start)" if overflow_seen else "inotify:coverage_uncertainty; dynamic directory or final-scan activity observed"),
        )
    coverage_established = not overflow_seen and not dynamic_directory_seen and not final_scan_activity_seen and not after.errors
    findings = reconcile(
        before.observations, after.observations, [interval] if interval and not after.errors else [],
        event_class="filesystem_state", observed_paths=observed_paths,
        coverage_established=coverage_established,
    )
    if target.exists():
        target.unlink()
    append_record(target, {
        "record_type": "watch_session", "root": str(root_path),
        "started_at": started, "completed_at": completed_at, "duration_seconds": duration,
        "collector": "linux-inotify-recursive", "watched_directories": watched_directories,
        "queue_overflow_seen": overflow_seen, "dynamic_directory_seen": dynamic_directory_seen,
        "final_scan_activity_seen": final_scan_activity_seen,
        "coverage_established": coverage_established,
        "pre_scan_errors": len(before.errors), "post_scan_errors": len(after.errors),
        "limitations": [
            "inotify does not identify the process or actor responsible for a change",
            "queue overflow does not reveal the exact first dropped event; interval is conservatively widened to watch start",
            "the observer records endpoint state; intermediate change-and-revert may be invisible",
            "this collector is a research adapter, not a tamper-proof kernel audit source",
        ],
    })
    for row in event_rows:
        append_record(target, {"record_type": "inotify_event", **row})
    if interval is not None:
        append_record(target, {
            "record_type": "collector_interval", "interval_id": interval.interval_id,
            "start": interval.start, "end": interval.end, "status": interval.status.value,
            "reason": interval.reason.value, "scope": interval.scope,
            "covered_event_classes": list(interval.covered_event_classes),
            "evidence_ref": interval.evidence_ref,
        })
    for finding in findings:
        append_record(target, {
            "record_type": "reconciliation", "outcome": finding.outcome,
            "before_path": finding.before.entry.path if finding.before else None,
            "after_path": finding.after.entry.path if finding.after else None,
            "classification": finding.classification.to_dict() if finding.classification else None,
            "reason": finding.reason,
        })
    result = {
        "ledger": str(target), "events": len(event_rows), "queue_overflow_seen": overflow_seen,
        "dynamic_directory_seen": dynamic_directory_seen,
        "final_scan_activity_seen": final_scan_activity_seen,
        "coverage_established": coverage_established, "findings": len(findings),
        "pre_scan_errors": len(before.errors), "post_scan_errors": len(after.errors),
        "verification": verify_ledger(target),
        "warning": "A clean run means only that no inotify queue overflow was observed during this session; it is not proof that every filesystem operation is observable.",
    }
    print(json.dumps(result, indent=2))
    return 0 if result["verification"]["valid"] else 1


def _simulate_telemetry(event_count: int, capacity: int, drain_every: int, seed: int, output: str) -> int:
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    events = generate_event_stream(event_count, seed=seed)
    simulation = simulate_bounded_queue(
        events, queue_capacity=capacity, drain_every=drain_every, scope="/lab"
    )
    if target.exists():
        target.unlink()
    append_record(target, {
        "record_type": "telemetry_simulation",
        "event_count": event_count,
        "queue_capacity": capacity,
        "drain_every": drain_every,
        "seed": seed,
        "delivered_count": len(simulation.delivered),
        "dropped_count": len(simulation.dropped),
        "interval_count": len(simulation.intervals),
        "warning": "Synthetic bounded-queue model only; not a measurement of Linux inotify queue behaviour.",
    })
    for event in simulation.delivered:
        append_record(target, {
            "record_type": "delivered_event", "sequence": event.sequence,
            "timestamp": event.timestamp, "path": event.path,
            "event_class": event.event_class, "action": event.action,
        })
    for event in simulation.dropped:
        append_record(target, {
            "record_type": "dropped_event", "sequence": event.sequence,
            "timestamp": event.timestamp, "path": event.path,
            "event_class": event.event_class, "action": event.action,
        })
    for interval in simulation.intervals:
        append_record(target, {
            "record_type": "collector_interval", "interval_id": interval.interval_id,
            "start": interval.start, "end": interval.end,
            "status": interval.status.value, "reason": interval.reason.value,
            "scope": interval.scope, "covered_event_classes": list(interval.covered_event_classes),
            "evidence_ref": interval.evidence_ref,
        })
    summary = {
        "ledger": str(target), "events": event_count,
        "delivered": len(simulation.delivered), "dropped": len(simulation.dropped),
        "intervals": len(simulation.intervals), "verification": verify_ledger(target),
        "warning": "Synthetic bounded-queue model only; not a measurement of Linux inotify queue behaviour.",
    }
    print(json.dumps(summary, indent=2))
    return 0 if summary["verification"]["valid"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="forace-v4", description="FORACE V4 research prototype")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="write a synthetic evidence ledger")
    demo.add_argument("--output", default="results/demo-ledger.jsonl")
    scan = sub.add_parser("scan", help="observe regular files below a controlled lab root")
    scan.add_argument("root")
    watch = sub.add_parser("watch", help="monitor a controlled Linux directory tree with inotify")
    watch.add_argument("root")
    watch.add_argument("--duration", type=float, default=60.0)
    watch.add_argument("--output", default="results/live-watch.jsonl")
    evaluate = sub.add_parser("evaluate", help="run synthetic classification and baseline comparison")
    evaluate.add_argument("--generated", type=int, default=0)
    evaluate.add_argument("--seed", type=int, default=7)
    sim = sub.add_parser("simulate-telemetry", help="simulate a bounded collector queue and event loss")
    sim.add_argument("--events", type=int, default=1000)
    sim.add_argument("--capacity", type=int, default=64)
    sim.add_argument("--drain-every", type=int, default=128)
    sim.add_argument("--seed", type=int, default=7)
    sim.add_argument("--output", default="results/telemetry-sim.jsonl")
    probe = sub.add_parser("probe-identity", help="test inode reuse and generation support on a chosen test volume")
    probe.add_argument("root")
    probe.add_argument("--iterations", type=int, default=1000)
    probe.add_argument("--output", default="results/identity-probe.json")
    verify = sub.add_parser("verify-ledger", help="verify a JSONL evidence ledger")
    verify.add_argument("path")
    args = parser.parse_args()

    if args.command == "demo":
        return _demo(args.output)
    if args.command == "scan":
        return _scan(args.root)
    if args.command == "watch":
        return _watch(args.root, args.duration, args.output)
    if args.command == "evaluate":
        scenarios = generate_scenarios(args.generated, args.seed) if args.generated else None
        print(json.dumps({
            "classifier": run_evaluation(scenarios),
            "baseline_comparison": compare_baselines(scenarios),
            "dataset": {"kind": "seeded_synthetic" if scenarios is not None else "fixed_scenarios",
                        "count": args.generated if scenarios is not None else None, "seed": args.seed if scenarios is not None else None},
        }, indent=2))
        return 0
    if args.command == "simulate-telemetry":
        return _simulate_telemetry(args.events, args.capacity, args.drain_every, args.seed, args.output)
    if args.command == "probe-identity":
        result = probe_identity_reuse(args.root, args.iterations)
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2))
        print(f"report: {target}")
        return 0
    if args.command == "verify-ledger":
        result = verify_ledger(args.path)
        print(json.dumps(result, indent=2))
        return 0 if result["valid"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())