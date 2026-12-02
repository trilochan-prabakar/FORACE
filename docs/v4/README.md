# FORACE V4 — Identity-Continuity Research Track

**Provisional research title:** Identity-Continuity-Aware Forensic Classification of Filesystem State Across Telemetry Blind Intervals

**Status:** Provisional topic selected for Phase 1 specification; targeted prior-art screen completed; one recent FIM paper requires full-text review before an unconditional novelty claim.

## Research question

Can a forensic file-integrity monitor classify the evidential status of each filesystem object after a known telemetry blind interval by combining collector-health intervals, verified pre/post content state, and reliable object-identity continuity — while abstaining when continuity cannot be established?

## Proposed four-state model

- `observed_modified`: a modification was observed during an interval for which the relevant collector's coverage is established.
- `baseline_consistent`: the same identified object has a post-gap state consistent with its pre-gap baseline. This does **not** prove that no intermediate change occurred or that the object did not change and revert.
- `blind_changed`: object identity is established, but verified post-gap state differs from the pre-gap state; the change is bounded to the blind interval, not attributed to an actor or exact operation.
- `unattributable`: identity continuity or evidence coverage is insufficient; the system refuses to attach the prior object's history to the current object.

Collector-loss reasons (e.g. queue overflow, collector restart, paused scan, ring-buffer loss) are separate interval metadata. A reason is recorded only when supported by collector-health evidence.

## Proposed identity model

Initial implementation target: Linux/ext4.

- Object identity: filesystem/device context + inode number + inode generation where available.
- Namespace-entry identity: each path/link entry is recorded separately from the underlying object.
- Hard links share object identity but retain distinct namespace-entry records.
- If a filesystem does not expose a sufficiently reliable generation value, the system must downgrade identity confidence or abstain; it must not silently pretend `(device,inode)` is universally unique across time.

Linux ext4 exposes inode generation through `FS_IOC_GETVERSION`; this is filesystem-specific, so portability must be evaluated rather than assumed.

## Research phases

- [x] Targeted prior-art screening and candidate refinement
- [x] Phase 1 — Formal research specification and novelty boundary
- [x] Phase 2 — Identity, interval and evidence-state model (prototype baseline, Linux identity adapter and bounded reuse probe)
- [ ] Phase 3 — Ground-truth dataset and telemetry-degradation harness (synthetic generator and queue-loss simulator implemented; empirical workload corpus and validated live loss injection remain)
- [x] Phase 4 — Deterministic evidence engine (prototype baseline)
- [ ] Phase 5 — Optional ML investigation (only if it adds measurable value)
- [ ] Phase 6 — Comparative evaluation and ablations
- [ ] Phase 7 — Robustness and adversarial testing
- [ ] Phase 8 — Final system, reproducibility package and paper

## Primary documents

- [Novelty verification and prior-art comparison](novelty-verification.md)

## Research safeguards

1. Do not claim novelty for generic filesystem gap detection, snapshot/log differencing, hash-based reconciliation, inode matching, collector-health monitoring, or event-loss recovery in isolation.
2. Keep ExDiff, FileCanopy, Wazuh and the 2026 Hybrid FIM paper as explicit comparators.
3. Do not infer actor/process identity from a post-gap hash difference.
4. Do not interpret a baseline-consistent endpoint hash as proof that no intermediate change occurred.
5. Do not claim an object is the same merely because its pathname is unchanged.
6. Keep object identity separate from hard-link/path-entry identity.
7. If identity generation is unavailable or ambiguous, emit `unattributable`.
8. Do not report results, benchmarks or novelty percentages before evidence exists.
9. V3 remains untouched.
10. The unrelated SQLCipher WAL proposal on branch `v4/research-foundation` is not part of this research direction and must not be merged.


## Implementation status (2 December 2026)

A runnable prototype now exists in the [v4/ implementation subtree](../../tree/v4/identity-continuity-research/v4). It includes typed identity/evidence models, Linux observation and inventory scanning, a recursive inotify adapter, queue-overflow and dynamic-watch uncertainty handling, collector-health intervals, path/identity reconciliation, a four-state classifier, a hash-chained JSONL ledger, fixed and seeded synthetic datasets, a bounded-queue loss simulator, comparative baselines, a bounded inode-reuse probe, tests and GitHub Actions CI.

The inotify adapter is implemented but has not yet been validated by the user on the intended ext4 environment or under a measured real queue-overflow event. The synthetic harness is not a real collector-loss dataset. Remaining work includes a ground-truth workload corpus, controlled ext4 inode-reuse experiments, measured inotify overflow validation, stronger baseline implementations, multi-gap aggregation, adversarial testing and full empirical evaluation. Do not treat synthetic correctness as production accuracy or as proof of research novelty.


## Current live-collector commands

~~~bash
cd v4
python -m pip install -e ".[dev]"
python -m forace_v4.cli watch ./forace-lab --duration 60 --output results/live-watch.jsonl
python -m forace_v4.cli verify-ledger results/live-watch.jsonl
python -m forace_v4.cli probe-identity /path/to/disposable-ext4-test-volume --iterations 5000
~~~

The inotify watch and identity probe are research tools. Run them only against a disposable lab directory and a test volume you control. A probe that does not observe inode reuse is inconclusive.
