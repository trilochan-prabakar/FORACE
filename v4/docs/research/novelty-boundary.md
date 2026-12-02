# Novelty boundary and prior-art status

## Proposed contribution

The candidate contribution is the **per-object forensic evidence model** that binds verified pre/post filesystem state to explicit collector-health blind intervals, distinguishes object identity from namespace-entry identity, and abstains when cross-gap object continuity cannot be established.

The candidate is the combination and its measured behavior, not the individual ingredients.

## Explicitly not claimed as novel

- File-integrity monitoring.
- Filesystem event collection or event-loss detection.
- Periodic scans and reconciliation.
- Snapshot-versus-log comparison.
- Hash-based content verification.
- Device/inode matching in isolation.
- Collector-health tracking in isolation.
- Hard-link awareness in isolation.
- Generic uncertainty or abstention in isolation.

## Prior-art comparators already screened

- **ExDiff — Adams et al., MASCOTS 2013, “Validating Storage System Instrumentation.”** Uses initial snapshots, activity traces, reality snapshots and metadata differences to infer logging gaps and likely omitted operations. This rules out broad claims around generic gap inference and snapshot/log differencing.
- **FileCanopy.** Inspected implementation includes SHA-256 fingerprints, device/inode identity, periodic reconciliation, watcher-overflow recovery, uncertain move inference and ambiguity handling. This rules out broad claims around hash/inode reconciliation and generic ambiguity abstention.
- **Wazuh FIM.** Inspected documentation and engineering discussions include event-loss handling, per-cgroup drop accounting and scope-level rewalk/rebaseline. This rules out broad claims around collector-loss recovery.
- **Kathala et al., ICSEDIS 2026, “Design and Implementation of a Hybrid Real-Time File Integrity Monitoring System using Event-Driven Detection and Hash Verification,” DOI 10.1109/ICSEDIS68157.2026.11518292.** The abstract names an Event-Loss Recovery Algorithm and Change Classification Algorithm. The full paper was not accessible during this implementation start. The overlap in its detailed identity model, interval semantics and classification remains unknown.

## Novelty status

**Promising candidate; not confirmed globally.** A complete prior-art claim requires the full 2026 paper and further literature/patent review. No novelty percentage is scientifically meaningful. The implementation must not present an unverified claim as fact.

## Decision rule

If the 2026 paper or another prior work already implements substantially the same combination of:
1. explicit health-interval-conditioned per-object evidence;
2. strong object identity continuity across the interval;
3. separate path/namespace-entry and object identity;
4. four-state evidence classification with mandatory abstention;

then refine or replace the research contribution. Do not merely rename the mechanism.
