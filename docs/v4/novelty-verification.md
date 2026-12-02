# FORACE V4 — Targeted Novelty Verification and Prior-Art Assessment

**Provisional title:** Identity-Continuity-Aware Forensic Classification of Filesystem State Across Telemetry Blind Intervals

**Screening date:** 2 December 2026  
**Status:** Targeted screening completed; proceed to Phase 1 specification with one explicit full-text verification blocker. This is not a worldwide novelty, patentability or freedom-to-operate opinion.

## 1. Exact proposed contribution

FORACE V4 investigates a narrow forensic problem:

> After a known filesystem-telemetry blind interval, can a system classify the evidential status of each filesystem object by binding its verified post-gap state to the relevant collector-health interval, but only when continuity of the underlying object identity can be established?

The proposed mechanism combines:

1. A time-bounded collector-health/loss interval ledger, including supported reason codes (overflow, restart, scan pause, ring-buffer loss).
2. Pre-gap and post-gap verified content-state observations.
3. Object identity distinct from pathname identity.
4. Explicit separation of underlying object identity from namespace-entry identity, so hard links are not collapsed into one path record.
5. A four-state per-object evidence model.
6. An abstention rule when identity continuity or collection coverage is insufficient.

The research does **not** claim to invent filesystem gap detection, event-loss recovery, snapshots, hash reconciliation, inode matching, or collector-health monitoring individually.

### Proposed evidence states

| State | Meaning | What it does not prove |
|---|---|---|
| `observed_modified` | A change was observed during a collector interval whose coverage is established for the relevant event class | Does not automatically identify the responsible actor unless independent process/audit evidence exists |
| `baseline_consistent` | Same identified object; verified post-gap state matches the recorded baseline | Does not prove no intermediate activity occurred; a change-and-revert can be invisible |
| `blind_changed` | Same identified object; verified post-gap state differs from pre-gap state; divergence is bounded to a blind interval | Does not identify the exact operation, time within the interval, or actor |
| `unattributable` | Object continuity or evidence coverage is insufficient | No prior object history is attached to the new/ambiguous object |

A collector reason is an interval-level observation, not proof that every object in scope changed or that a specific file operation was dropped.

## 2. Closest prior art: ExDiff (2013)

**Ian F. Adams et al., “Validating Storage System Instrumentation,” MASCOTS 2013.**

- Paper: https://www.crss.us/media/pubs/cd9a3d0110e4df45512c0a722ef60bf9faa41a90.pdf
- Publication page: https://www.crss.us/pub/adams-mascots13.html

### What ExDiff already does

The full paper was inspected.

- ExDiff operates at the level of file/object metadata.
- It takes an initial metadata snapshot, an activity trace, and a later reality snapshot.
- It replays/mapps logged actions to compute an expected snapshot.
- It compares expected and reality snapshots file by file.
- It uses DBSCAN over mismatched metadata timestamps to estimate when and for how long a logger may have dropped entries.
- It examines metadata-diff signatures to identify likely omitted action types, including specific operations such as file creation.
- It discusses rename ambiguity and matching metadata across files.
- It explicitly notes that omitted actions can be masked by later actions and that gap estimates can be inaccurate.

Relevant paper sections: ExDiff design, gap identification, omission classification, evaluation and future work (notably pp. 3–7 in the inspected PDF; verify pagination against the final archival copy before citation).

### What FORACE must not claim

ExDiff already establishes:
- file/object-level comparison;
- snapshot-versus-log coverage validation;
- inferred temporal gap estimation;
- identification of likely omitted operation types;
- use of object metadata to resolve some rename ambiguity.

Therefore FORACE cannot claim novelty for generic per-file gap detection, snapshot/log differencing, identifying missing file operations from metadata deltas, or temporal gap estimation.

### Narrow distinction to test

In the inspected implementation, ExDiff retrospectively infers logger gaps from activity-log/snapshot mismatches. It does not establish the proposed model of:
- a live, explicit collector-health interval ledger with source/reason/coverage semantics;
- per-object content-hash state bound to a known health interval;
- object identity continuity based on filesystem identity generation rather than path/name matching alone;
- a separate hard-link namespace-entry model;
- the explicit four-state evidence classification with mandatory abstention when continuity is not provable.

This is a difference in the proposed evidence model and system semantics, not proof that ExDiff could never be extended to implement them.

## 3. FileCanopy — concrete implementation prior art

**Repository:** https://github.com/Aulteran/FileCanopy  
**Inspected commit:** `e8322f4ff4cada511c81d151f9831e1edbab11a9`  
**Key document:** https://github.com/Aulteran/FileCanopy/blob/e8322f4ff4cada511c81d151f9831e1edbab11a9/docs/adr/ADR-011-import-identity-and-reconciliation.md  
**Key implementation:** `apps/api/app/storage/reconcile.py`, `watcher.py`, `service.py`.

### Capabilities confirmed in source/design

- SHA-256 content fingerprints.
- Device/inode identity matching.
- Periodic scans and watcher-hint reconciliation.
- Immediate full-root reconciliation after `IN_Q_OVERFLOW`.
- Ambiguous hash matches are not linked.
- Inferred moves are explicitly marked uncertain.
- Per-root scan runs with start/end, trigger, counts and outcome.
- File-level events for external modification, missing, reappeared and inferred move.
- Mass-change suspension to avoid silently accepting a replaced mount.

### Narrow distinction

The inspected ADR and code do not establish per-file collector-health reason tags linked to explicit blind intervals, inode-generation continuity, or the proposed four-state forensic evidence semantics. The code's principal inode identity is `(st_dev, st_ino)`; its hash matching and ambiguity behavior are genuine prior art and must be credited.

FileCanopy is a file-library reconciliation system, not a peer-reviewed forensic method. Its implementation nevertheless prevents us from claiming generic hash/inode reconciliation or ambiguity abstention as new.

## 4. Wazuh — important and close engineering prior art

### 4.1 Host FIM downtime/restart behavior

- Issue #22199: https://github.com/wazuh/wazuh/issues/22199
- Issue #35449: https://github.com/wazuh/wazuh/issues/35449

These issues document the known blind spot where changes made while an agent is down or before the first scan completes can be silently absorbed into a new baseline. This is a concrete motivation for the problem, not a novelty claim.

### 4.2 Container FIM event-loss architecture

- Consolidated design issue #39636: https://github.com/wazuh/wazuh/issues/39636
- FIM/eBPF integration spike #37533: https://github.com/wazuh/wazuh/issues/37533
- Current FIM behavior: https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/how-it-works.html
- eBPF provider health/queue configuration: https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html

The inspected Wazuh 5.1.0 container-FIM engineering design describes:
- kernel ring-buffer events with cgroup identity;
- per-cgroup drop accounting;
- `rewalkContainer` when loss is attributable to a container/cgroup;
- `rebaselineAll` when loss is unattributable or the unknown-cgroup queue overflows;
- container-scoped file inventory and file-level diff/alerts;
- device/inode metadata in the event contract.

The same design records that container restart rebaseline behavior was not settled in the inspected version and that the baseline may be rebuilt at startup with first-scan alerts suppressed.

### Narrow distinction to test

Wazuh already performs scope-level loss attribution and recovery. FORACE cannot claim novelty for associating a loss signal with a monitored scope and rewalking/rebaselining that scope.

The proposed distinction is the per-object evidence semantics after recovery: object identity continuity across the blind interval, path/link identity separation, per-object binding to the relevant health interval and reason, and explicit `baseline_consistent` / `blind_changed` / `unattributable` states. The inspected Wazuh design does not establish this exact per-object evidence-state model.

This is a scoped comparison against the inspected 5.1.0 design/issues, not a statement about every Wazuh release or all future implementations.

## 5. Recent 2026 paper — unresolved full-text comparison

**Kathala et al., “Design and Implementation of a Hybrid Real-Time File Integrity Monitoring System using Event-Driven Detection and Hash Verification,” ICSEDIS 2026, pp. 1366–1371.**

- IEEE record: https://ieeexplore.ieee.org/abstract/document/11518292
- DOI: https://doi.org/10.1109/ICSEDIS68157.2026.11518292
- Bibliographic record: https://jglobal.jst.go.jp/en/detail?JGLOBAL_ID=202602261923088916

The accessible abstract explicitly names:
- an Event-Loss Recovery Algorithm;
- adaptive polling;
- a Change Classification Algorithm;
- a File Criticality Scoring Algorithm;
- hybrid event-driven detection and hash verification.

This is a major direct comparator. The full text was not accessible in the sources inspected during this screening. Therefore, the exact algorithm, file identity model, collector-health semantics, and whether it implements per-file reason attribution remain **unverified**.

**Blocking literature task:** obtain and inspect the full six-page paper before making a final publication-level novelty claim. If it already implements the same per-object identity-continuity and health-interval evidence states, the candidate must be revised or rejected. The abstract alone is insufficient to decide that question.

## 6. Other relevant 2026 work

### A Low-Latency File Integrity Notification Framework for Multi-Server Environments

Sanjay, Yuvaraj and Sivanantham, ICMSCI 2026, pp. 194–200.

- DOI: https://doi.org/10.1109/ICMSCI67830.2026.11469350
- Record: https://eurekamag.com/research/106/382/106382457.php

The accessible summary describes a distributed inotify/Watchdog-based real-time file-change notification system with centralized management. It is relevant to FIM architecture and event notification, but the available summary does not establish blind-interval object identity or per-object forensic evidence classification. Full-text inspection is desirable.

### Intelligent File Integrity Monitoring Through Hybrid Cryptographic Verification and Pre-Trained Machine Learning

Deepthi et al., IEEE CONECCT 2026.

- DOI: https://doi.org/10.1109/CONECCT68978.2026.11700664
- Record: https://backend.eurekamag.com/research/112/044/112044119.php
- Repository: https://github.com/mdeepthi1203/fim-secure-ml

This work combines HMAC/hash verification with Random Forest classification of benign versus malicious modifications. It overlaps with generic ML-enhanced FIM and false-alarm reduction, not necessarily with the proposed telemetry-gap identity/evidence model. It is a comparator if ML is later included; ML is not the core novelty claim.

## 7. Patent screening

### US10282426B1 — Asset inventory reconciliation services for use in asset management architectures

- https://patents.google.com/patent/US10282426B1/en

This patent describes collector-health services, collector-error data, asset inventory and asset reconciliation. Claim 1 concerns normalizing asset information and reconciling newly discovered assets against previously reconciled assets.

This is relevant broad prior art for combining collector health and asset reconciliation. The inspected independent claim does not specifically establish filesystem object identity continuity across telemetry blind intervals or the proposed per-file four-state evidence model. It prevents broad claims about collector-health-aware asset reconciliation.

### US20260058888A1 — Observability data trace sampling based on infrastructure health and situational awareness

- https://patents.google.com/patent/US20260058888A1/en

This patent concerns adjusting observability telemetry sampling based on infrastructure/collector health. It is adjacent to health-aware telemetry collection, but does not establish the proposed filesystem object-state classification mechanism.

### Other FIM patents

- US20230244786A1 / US12353548B2, File Integrity Monitoring: https://patents.google.com/patent/US20230244786A1/en
- US12682057B2, Cloud-based file integrity monitoring: https://patents.google.com/patent/US12682057B2/en

These cover monitoring files, hashes, event-driven content snapshots and integrity verification. They must be considered in a fuller patent-claim comparison, but the inspected material does not show the exact proposed evidence-state model.

This patent screening is not a legal opinion on claim scope, non-obviousness or freedom to operate.

## 8. Technical feasibility: object identity generation

The proposed initial target is Linux/ext4.

The Linux ext4 documentation lists `EXT4_IOC_GETVERSION` / `FS_IOC_GETVERSION` for retrieving the inode `i_generation` value. The kernel UAPI defines `FS_IOC_GETVERSION`; ext4 implements the ioctl by returning its inode generation.

Sources:
- https://www.kernel.org/doc/html/latest/admin-guide/ext4.html
- https://github.com/torvalds/linux/blob/master/include/uapi/linux/fs.h
- https://github.com/torvalds/linux/blob/master/fs/ext4/ioctl.c

Important limitations:
- This is not a universal portable interface for every filesystem.
- Generation values are finite and filesystem-specific.
- A fallback to `(device,inode)` alone cannot be treated as equivalent proof of long-lived identity across arbitrary deletion/reuse.
- Unsupported or ambiguous identity must result in `unattributable`, not a guessed link.
- Hard links require a separate namespace-entry representation; a shared inode does not mean multiple paths are the same directory entry.

The first prototype/evaluation should therefore target ext4 and explicitly measure the behavior of the generation ioctl under delete/recreate and inode-reuse experiments. Other filesystems can be added only with a separately justified identity source.

## 9. Refined research gap

The broad idea of detecting missing filesystem events and reconciling post-gap state is already established by ExDiff, FileCanopy, Wazuh and recent FIM work.

The defensible candidate gap is narrower:

> A per-object forensic evidence model that binds verified pre-gap and post-gap file state to explicit collector-health blind intervals, preserves the distinction between underlying object identity and namespace-entry identity, and abstains from attributing a post-gap state to a prior object when identity continuity cannot be established.

The expected contribution is not a new hash algorithm or generic gap-recovery mechanism. It is the formal evidence-state and identity-continuity model, plus a measured demonstration that it reduces false historical attribution compared with path-only, hash/inode-only and scope-level recovery baselines.

## 10. Research questions

- **RQ1:** How reliably can object identity be maintained across a telemetry blind interval using filesystem identity generation, mount/device context and separate hard-link entry tracking?
- **RQ2:** Can collector-health intervals be bound to per-object pre/post state differences without implying unsupported actor or operation attribution?
- **RQ3:** Does the four-state model reduce false identity continuity and false historical attribution compared with path-based reconciliation and hash/inode matching?
- **RQ4:** How do inode reuse, rename, hard links, same-path replacement, identical-content files and change/revert sequences affect classification?
- **RQ5:** How does the system behave under queue overflow, restart, scan pause and ring-buffer loss with overlapping or uncertain health intervals?
- **RQ6:** What is the precision/recall/coverage trade-off when the system abstains on ambiguous identity?
- **RQ7:** What are the runtime, memory and hashing overheads?

## 11. Experimental baselines and metrics

### Baselines

1. Path-only post-gap reconciliation.
2. Hash-only pre/post state comparison.
3. Device/inode and hash matching with ambiguity abstention (FileCanopy-style baseline).
4. ExDiff-style snapshot/activity-log expectation differencing.
5. Wazuh-style scope-level loss recovery/re-walk/rebaseline where reproducible.
6. Proposed identity-continuity-aware evidence classification.

The 2026 Hybrid FIM paper should be added once its full text and implementation details are available.

### Metrics

- Object identity continuity precision and false-link rate.
- Per-object state classification precision/recall/F1.
- Blind-interval association precision.
- Reason-code attribution precision.
- Unattributable/abstention rate.
- Risk-versus-coverage curve for definitive classifications.
- False same-object attribution under inode reuse and path replacement.
- Hard-link entry correctness.
- Recovery latency, CPU, memory and hashing I/O.

A high abstention rate is not automatically a failure: the key measure is whether abstention prevents false attribution while retaining useful coverage.

## 12. Current novelty assessment and decision

### What is already known

- Detecting logging gaps using snapshots and traces: ExDiff.
- Per-file hash/inode reconciliation and ambiguity abstention: FileCanopy.
- Scope-level event-loss recovery and rewalk/rebaseline: Wazuh container FIM design.
- Hybrid event-loss recovery and change classification: 2026 FIMS paper (full text still to inspect).
- Collector health plus asset reconciliation as broad architecture: US10282426B1.
- Filesystem inode generation access on ext4: Linux kernel interface.

### What remains a plausible contribution

The exact combination of:
- explicit collector-health interval and reason evidence;
- per-object state change bounded to that interval;
- generation-aware object identity continuity;
- separate hard-link/path-entry identity;
- four-state forensic classification;
- mandatory abstention when continuity is not supported.

No exact implementation of this complete combination was identified in the accessible sources examined. This is a scoped result, not proof that no equivalent exists anywhere.

### Decision

**Proceed with FORACE V4 Phase 1 using the refined topic above.**

Do not yet write an absolute novelty or first-ever claim. The 2026 Hybrid FIM full-text review is a required final prior-art check before a paper submission or public novelty claim. If that paper or another source already implements the same object-identity/health-interval/evidence-state mechanism, revise the contribution rather than ignore the overlap.

## 13. Immediate next work

1. Obtain the full Kathala et al. 2026 Hybrid FIM paper and inspect its Event-Loss Recovery and Change Classification algorithms.
2. Inspect the complete Wazuh 5.1.0 container-FIM implementation/tests for whether per-file reason/health linkage is persisted or only used to trigger a scope rewalk.
3. Re-run FileCanopy source/test comparison against the exact commit pinned above.
4. Verify ext4 generation ioctl behavior and limitations.
5. Freeze the final problem statement, formal evidence semantics, and ground-truth experimental design.
6. Only then begin implementation.

**No experimental performance results are claimed in this document.**
