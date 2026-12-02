"""Command-line entry point for FORACE V4."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .classifier import classify
from .datasets import generate_scenarios
from .evaluation import compare_baselines, run_evaluation
from .inventory import scan_tree
from .ledger import append_record, verify_ledger
from .models import EvidenceState
from .scenarios import default_scenarios


def _demo(output: str) -> int:
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    for scenario in default_scenarios():
        observed = scenario.expected is EvidenceState.OBSERVED_MODIFIED
        classification = classify(
            scenario.before,
            scenario.after,
            scenario.interval,
            observed_change=observed,
            coverage_established=observed,
            event_class=scenario.event_class,
        )
        payload = {
            "scenario": scenario.name,
            "ground_truth": scenario.expected.value,
            "description": scenario.description,
            "classification": classification.to_dict(),
            "before": {
                "path": scenario.before.entry.path,
                "identity": scenario.before.identity.to_dict(),
                "state": scenario.before.state.to_dict(),
                "observed_at": scenario.before.observed_at,
            },
            "after": {
                "path": scenario.after.entry.path,
                "identity": scenario.after.identity.to_dict(),
                "state": scenario.after.state.to_dict(),
                "observed_at": scenario.after.observed_at,
            },
            "interval": None if scenario.interval is None else {
                "interval_id": scenario.interval.interval_id,
                "start": scenario.interval.start,
                "end": scenario.interval.end,
                "status": scenario.interval.status.value,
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
        "root": inventory.root,
        "observation_count": len(inventory.observations),
        "error_count": len(inventory.errors),
        "observations": [{
            "path": item.entry.path,
            "identity": item.identity.to_dict(),
            "state": item.state.to_dict(),
            "observed_at": item.observed_at,
        } for item in inventory.observations],
        "errors": [{"path": item.path, "error": item.error} for item in inventory.errors],
        "warning": "Live identity generation is best-effort; inspect each observation's generation field before making continuity claims.",
    }, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="forace-v4", description="FORACE V4 research prototype")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="write a synthetic evidence ledger")
    demo.add_argument("--output", default="results/demo-ledger.jsonl")
    scan = sub.add_parser("scan", help="observe regular files below a controlled lab root")
    scan.add_argument("root")
    evaluate = sub.add_parser("evaluate", help="run synthetic classification and baseline comparison")
    evaluate.add_argument("--generated", type=int, default=0, help="generate this many seeded scenarios instead of the fixed corpus")
    evaluate.add_argument("--seed", type=int, default=7, help="random seed for generated scenarios")
    verify = sub.add_parser("verify-ledger", help="verify a JSONL evidence ledger")
    verify.add_argument("path")
    args = parser.parse_args()

    if args.command == "demo":
        return _demo(args.output)
    if args.command == "scan":
        return _scan(args.root)
    if args.command == "evaluate":
        scenarios = generate_scenarios(args.generated, args.seed) if args.generated else None
        print(json.dumps({
            "classifier": run_evaluation(scenarios),
            "baseline_comparison": compare_baselines(scenarios),
            "dataset": {"kind": "seeded_synthetic" if scenarios is not None else "fixed_scenarios",
                        "count": args.generated if scenarios is not None else None,
                        "seed": args.seed if scenarios is not None else None},
        }, indent=2))
        return 0
    if args.command == "verify-ledger":
        result = verify_ledger(args.path)
        print(json.dumps(result, indent=2))
        return 0 if result["valid"] else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
