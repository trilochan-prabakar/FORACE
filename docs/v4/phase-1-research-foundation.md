# FORACE V4 — Phase 1 Research Foundation

**Working title:** Identity-Continuity-Aware Forensic Classification of Filesystem State Across Telemetry Blind Intervals

**Target environment:** Linux/ext4 for the initial controlled prototype. Other filesystems are out of scope until their object-identity guarantees are separately verified.

**Research status:** Provisional topic selected after targeted prior-art screening. The 2026 Hybrid FIM full-text comparison remains an explicit prior-art gate.

## 1. Problem statement

Filesystem integrity monitoring systems commonly combine event-driven collection with periodic scans or reconciliation. Event streams can become incomplete because a collector stops, restarts, pauses, overflows a queue, loses ring-buffer records, or otherwise fails to provide complete coverage. A later filesystem scan may establish the current state of a file, but it does not automatically establish what happened during the unobserved interval or whether the file at a familiar pathname is the same underlying filesystem object that was present before the gap.

This creates a forensic attribution problem. A path-based system may attach the history of a pre-gap file to a replacement created at the same path. A hash-based system can establish a content difference but cannot, by itself, prove object continuity or identify the operation, actor, or exact time of the change. A collector-level or container-level recovery operation can restore current inventory while leaving the evidential meaning of individual file states unclear.

FORACE V4 investigates a per-object evidence model that combines (i) explicit collector-health intervals and supported loss reasons, (ii) verified pre-gap and post-gap content/metadata observations, and (iii) filesystem object identity with continuity checks. The model separates underlying object identity from namespace-entry identity, including hard links, and assigns each object one of four evidence states: `observed_modified`, `baseline_consistent`, `blind_changed`, or `unattributable`.

The system will attribute a verified state divergence only to a bounded blind interval when object continuity and interval coverage are sufficiently supported. It will abstain when identity continuity is ambiguous or unavailable. It will not infer an actor, exact operation, or exact change time from a post-gap hash difference alone.

The initial implementation will target Linux/ext4, where inode generation can be queried through the ext4-supported `FS_IOC_GETVERSION` interface. The research will measure identity-linking errors, state-classification accuracy, abstention/coverage trade-offs and system overhead under controlled monitoring failures.

## 2. Research gap

Existing work already addresses important parts of this problem:

- ExDiff detects logging coverage gaps using initial snapshots, activity traces and reality snapshots; it estimates gap intervals and identifies likely omitted action types.
- FileCanopy implements SHA-256/device-inode reconciliation, periodic scans, watcher-overflow recovery, uncertain move inference and abstention on ambiguous matches.
- Wazuh provides event-loss handling and scope-level rewalk/rebaseline behavior, including per-cgroup drop accounting in its inspected container-FIM design.
- Recent 2026 FIM research explicitly names event-loss recovery and change classification.

Therefore, FORACE V4 does not claim novelty for generic gap detection, snapshot differencing, hash reconciliation, inode matching, collector-health monitoring, event-loss recovery, or re-baselining.

The candidate gap is narrower:

> A per-object forensic evidence model that binds verified pre-gap and post-gap file state to explicit collector-health blind intervals, preserves the distinction between underlying object identity and namespace-entry identity, and abstains from attributing a post-gap state to a prior object when identity continuity cannot be established.

The distinction and its limits are documented in [the novelty verification](novelty-verification.md). The full text of Kathala et al. (ICSEDIS 2026) must be inspected before a final publication-level novelty claim.

## 3. Research objectives

### Primary objectives

- **O1 — Collector-health interval model:** Define time-bounded health/loss records with source identity, monitored scope, event class, start/end times, health status and evidence-supported reason codes.
- **O2 — Object identity continuity:** Evaluate filesystem/device context, inode number and inode generation for identifying the same ext4 object across rename, replacement, deletion/recreation and inode reuse.
- **O3 — Namespace-entry separation:** Represent hard-link/path entries separately from the underlying inode object, without conflating multiple names with multiple underlying objects.
- **O4 — Evidence-state classification:** Define and implement the four-state per-object model with explicit rules for state transitions and abstention.
- **O5 — Bounded temporal attribution:** Associate a verified state divergence with a blind interval only when the observation window and collector-health evidence support that bound.
- **O6 — Forensic provenance:** Preserve pre/post hashes, identity fields, path/link observations, collector-health records, interval references, confidence/limitations and rejected identity matches.

### Supporting objectives

- **O7:** Quantify false identity links and false historical attribution.
- **O8:** Measure the risk/coverage trade-off introduced by abstention.
- **O9:** Compare the proposed method against path-only, hash-only, inode/hash reconciliation, ExDiff-style and scope-level recovery baselines.
- **O10:** Investigate ML only if it addresses a demonstrated subproblem and improves measured performance over deterministic methods.

## 4. Research questions

| ID | Research question |
|---|---|
| RQ1 | How reliably can filesystem object identity be maintained across a telemetry blind interval using filesystem/device context, inode number and inode generation? |
| RQ2 | Can collector-health intervals be bound to per-object pre/post state differences without implying unsupported actor or operation attribution? |
| RQ3 | Does the four-state model reduce false identity continuity and false historical attribution compared with path-based reconciliation and hash/inode matching? |
| RQ4 | How do inode reuse, rename, hard links, same-path replacement, identical-content files and change/revert sequences affect classification? |
| RQ5 | How does the model behave under queue overflow, collector restart, scan pause and ring-buffer loss, including overlapping or uncertain health intervals? |
| RQ6 | What is the precision/recall/coverage trade-off when the system abstains on ambiguous identity? |
| RQ7 | What are the runtime, memory and hashing-I/O costs? |

## 5. Hypotheses

### H1 — Identity-aware attribution

When a pre-gap and post-gap object have matching filesystem context, inode and inode generation, and the relevant evidence is intact, FORACE can establish object continuity more reliably than path-only matching or device/inode matching without generation.

### H2 — Evidence-state benefit

The four-state model will reduce false claims that a post-gap file is the same object or that no change occurred, compared with a baseline that reports only a path/hash difference.

### H3 — Abstention benefit

Explicitly classifying ambiguous or unsupported identity as `unattributable` will reduce false historical attribution, at the cost of reduced definitive-classification coverage.

### H4 — Interval-bounded reporting

When collector-health evidence identifies one bounded blind interval between valid observations, a changed state for an identity-continuous object can be reported as `blind_changed` and associated with that interval without claiming an exact operation time or actor.

All hypotheses require experimental testing.

## 6. Formal evidence semantics

### 6.1 Collector-health interval

Each interval record should include, at minimum:

- collector/source identifier and version;
- monitored filesystem/root/mount scope;
- covered event classes;
- health transition and coverage status;
- monotonic start/end timestamps (plus wall-clock mapping where needed);
- reason code and supporting raw collector record;
- whether the interval boundary is exact, bounded or uncertain.

Proposed reason codes include `queue_overflow`, `collector_restart`, `scan_pause`, `ring_buffer_loss`, and `unknown_loss`. These labels must reflect actual source evidence. A reason must not be inferred from a mere absence of events.

### 6.2 Object identity and namespace identity

Initial ext4 object identity:

\[
I_{object}=(filesystem/mount\ context, device, inode, inode\ generation)
\]

Namespace-entry identity is separate and includes the parent/name/link observation. Multiple hard links can refer to the same underlying object but remain distinct namespace entries.

The exact filesystem-context key and inode-generation acquisition method will be specified and tested in Phase 2. If generation is unavailable, unsupported or ambiguous, the engine must not silently downgrade the result to a proven long-lived identity.

### 6.3 Evidence states

| State | Required evidence | Permitted conclusion |
|---|---|---|
| `observed_modified` | Valid event observation plus verified object/state correspondence during a coverage-qualified interval | A modification was observed |
| `baseline_consistent` | Same object identity established; post-gap measured state equals pre-gap baseline | Endpoint state is baseline-consistent; intermediate activity remains unknown |
| `blind_changed` | Same object identity established; verified post-gap state differs; one or more relevant blind intervals bound the divergence | Object state changed sometime within the bounded unobserved interval |
| `unattributable` | Identity or coverage insufficient, multiple candidate identities, unsupported filesystem identity, or ambiguous interval association | No prior-object attribution is made |

A state change may be attributed to a blind interval only as a temporal bound. It does not establish who changed the file, what exact syscall occurred, how many modifications happened, or whether the change was malicious.

If multiple blind intervals occur between the only two valid observations and cannot be distinguished, the output must preserve the candidate interval set or remain `unattributable`; it must not invent a single responsible interval.

### 6.4 Important limitation: change and reversion

If a file changes and later returns to the same measured hash and metadata before the post-gap snapshot, the system may classify its endpoint as `baseline_consistent`. It cannot conclude that no intermediate activity occurred. This limitation must be tested and stated prominently.

## 7. Scope

### In scope

- Linux/ext4 initial target.
- File content hashes and selected metadata.
- Collector health and known event-loss intervals.
- Queue overflow, restart, scan pause and ring-buffer loss.
- Object identity across rename, path replacement and inode reuse.
- Hard-link namespace-entry tracking.
- Per-object evidence-state classification.
- Explicit abstention and uncertainty reporting.
- Deterministic baselines and optional ML investigation.
- Reproducible ground-truth experiments.

### Out of scope

- Claiming process/actor attribution from file hashes alone.
- Reconstructing every intermediate operation from only pre/post snapshots.
- Proving absence of change from matching endpoint hashes.
- Treating path equality as object identity.
- Treating `(device,inode)` as universally stable across time and all filesystems.
- Claiming cross-filesystem portability without a verified identity source.
- Generic malware classification as the primary contribution.
- AI/ML as a mandatory component.

## 8. Experimental design

### 8.1 Ground-truth scenarios

Generate controlled ext4 filesystem workloads with independent ground-truth records. Include:

- observed modifications during healthy monitoring;
- changes during queue overflow;
- changes during collector stop/restart;
- changes during scan pauses;
- eBPF ring-buffer loss;
- file rename and directory move;
- same-path deletion/recreation;
- inode reuse;
- hard-link creation/removal and writes through alternate links;
- identical-content files;
- change followed by reversion;
- multiple blind intervals;
- ambiguous collector-health intervals;
- overlapping scopes and simultaneous failures.

Capture pre-gap and post-gap content hashes, metadata, inode generation, namespace entries, raw health logs and actual operation ground truth.

### 8.2 Baselines

1. Path-only reconciliation.
2. Hash-only pre/post comparison.
3. Device/inode + hash reconciliation with ambiguous matches abstained.
4. ExDiff-style expected-state and snapshot-differencing baseline.
5. Wazuh-style scope-level loss recovery/re-walk/rebaseline where a fair reproducible setup is possible.
6. Proposed identity-continuity-aware four-state classification.

Add the 2026 Hybrid FIM paper as a comparator after obtaining and inspecting its full text.

### 8.3 Metrics

- Object identity continuity precision and false-link rate.
- Per-object state classification precision, recall and macro-F1.
- Blind-interval association precision.
- Collector reason-code attribution precision.
- Abstention rate.
- Risk-versus-coverage curve for definitive classifications.
- False same-object attribution under inode reuse and same-path replacement.
- Hard-link namespace-entry correctness.
- Change/reversion overclaim rate.
- Runtime, memory, CPU and hashing I/O.

The denominator for every metric and treatment of unknown ground-truth cases must be defined before evaluation. A high abstention rate is not automatically a failure; measure whether abstention prevents false attribution while retaining useful coverage.

## 9. Validity threats

- **Filesystem identity portability:** inode generation is filesystem-specific; unsupported environments must abstain.
- **Hash endpoint limitation:** pre/post equality cannot reveal changes that revert before the second snapshot.
- **Clock alignment:** collector-health intervals and filesystem observations may use different clocks; monotonic time and bounded mapping are required.
- **Multiple gaps:** a state delta between snapshots may span more than one blind interval.
- **Hard links:** object-level state and namespace-entry history must not be conflated.
- **Concurrent scans:** non-atomic snapshots may create inconsistent observations; snapshot boundaries and scan consistency must be measured.
- **Collector health is not causation:** a collector outage can bound when a change occurred but does not prove that the outage caused the change.
- **Prior art:** the 2026 Hybrid FIM full text remains to be inspected.

## 10. Expected contributions

Subject to successful experiments:

- **C1:** A formal per-object evidence-state model for filesystem state changes across known telemetry blind intervals.
- **C2:** An identity-continuity method using filesystem-specific generation information, with explicit fallback/abstention semantics.
- **C3:** A separate model for underlying file-object identity and hard-link namespace-entry identity.
- **C4:** A collector-health interval ledger and evidence-binding method that bounds state divergence without overclaiming operation or actor attribution.
- **C5:** A reproducible evaluation showing the effect of identity-aware abstention on false attribution and coverage.

These are expected contributions, not results already achieved.

## 11. Decision and next phase

The targeted prior-art screen found strong partial overlap but no exact implementation of the complete proposed evidence model in the accessible sources reviewed. The candidate is sufficiently differentiated to proceed to Phase 2 research specification, provided the contribution remains narrow and is tested against ExDiff, FileCanopy, Wazuh and the 2026 Hybrid FIM paper.

**Next:** Phase 2 — specify and test the identity model, collector-health interval semantics, four-state transition rules and ground-truth experiment protocol. Do not begin implementation until these definitions are stable and the 2026 Hybrid FIM full-text comparison is resolved.
