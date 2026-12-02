# Research design

## Working title

Identity-Continuity-Aware Forensic Classification of Filesystem State Across Telemetry Blind Intervals.

## Research question

Can an evidence model that combines explicit collector-health intervals, verified pre/post filesystem observations, and generation-aware object identity reduce false historical attribution after telemetry blind intervals compared with path-only and weaker reconciliation baselines?

## Sub-questions

1. How often does path-only reconciliation attach pre-gap history to a replacement object at the same pathname?
2. Does inode generation, combined with filesystem and mount context, reduce false continuity matches under inode reuse?
3. How should hard links be represented so multiple namespace entries can refer to one underlying object without collapsing their path histories?
4. What is the trade-off between abstention rate and false attribution when generation metadata is unavailable?
5. How do queue overflow, collector restart, scan pause and unknown loss affect the evidence state assigned to each object?

## Hypotheses to test

- **H1:** Path-only reconciliation produces false continuity attribution in controlled same-path replacement cases.
- **H2:** Requiring a strong object-identity tuple reduces false continuity attribution, at the cost of more unattributable outcomes when generation is unavailable.
- **H3:** Explicit namespace-entry records preserve hard-link path distinctions while maintaining a shared underlying object identity.
- **H4:** The four-state model communicates uncertainty more faithfully than a binary changed/unchanged label.

These are hypotheses, not results. They must be evaluated against a ground-truth harness and later on a validated Linux/ext4 test environment.

## Variables

### Independent variables
- Collector status: healthy, degraded, lost, unknown.
- Loss reason: queue overflow, restart, scan pause, ring-buffer loss, unknown.
- Object identity quality: generation available/unavailable; same/different generation.
- Namespace change: stable path, rename, hard-link addition/removal, same-path replacement.
- File state: unchanged, content changed, metadata changed, changed-and-reverted.

### Dependent variables
- Evidence-state classification.
- False continuity attribution count.
- False blind_changed count.
- Abstention rate.
- Classification precision/recall per state.
- Processing time and memory overhead.

## Ground truth

Every synthetic scenario records the true object identity, content state, path history, event coverage and injected loss interval. The harness must preserve the ground-truth labels independently of the classifier implementation to avoid circular evaluation.

## Baselines

1. Path-only: pathname continuity is treated as object continuity.
2. Content-only: hashes identify endpoint equality/difference but do not establish identity.
3. Device/inode-only: ignores inode generation.
4. Scope-level recovery: re-establishes inventory at a monitored scope but does not provide the proposed per-object continuity state.
5. Proposed classifier: uses interval evidence, verified endpoint state, strong identity and abstention.

## Experimental discipline

- Report all scenarios, including failures and abstentions.
- Separate synthetic results from live filesystem results.
- Do not infer process/actor identity from content differences.
- Do not claim endpoint equality proves no intermediate operation.
- Do not use one filesystem's behavior as evidence of portability to another.
- Record kernel, filesystem, mount options and ioctl support for every live run.
- Pre-register scenario definitions and metrics before interpreting results.
