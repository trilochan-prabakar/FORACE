# Evidence and identity model

## Two identities, not one

A filesystem object is not a pathname. A namespace entry is a path/name binding that refers to an object. Multiple hard-link entries can refer to one inode; a pathname can also be rebound to a different inode after deletion and recreation.

FORACE V4 therefore stores:
- **Object identity:** filesystem/device context, mount context, inode number and inode generation where available.
- **Namespace-entry identity:** the observed path, maintained separately from the object identity.

The initial Linux adapter queries FS_IOC_GETVERSION as a best-effort inode-generation source. This interface is filesystem/kernel dependent. If it fails, generation is None, the identity is weak, and cross-gap continuity is not accepted. A non-null generation is stronger evidence, not proof of a globally unique or permanent object identifier: generation width, reuse and wraparound semantics depend on the filesystem. Run the bounded identity probe on the actual test volume and report whether inode reuse was observed; a run with no reuse is inconclusive.

## Observation

A file observation includes:
- research timestamp supplied by the collector (the current prototype uses wall-clock time in the live observer);
- namespace path;
- object identity;
- SHA-256 content digest;
- size, mode, mtime, ctime, uid and gid;
- source and verification status.

The observer opens the final path component with O_NOFOLLOW, requires a regular file, hashes through one descriptor, and checks selected metadata before/after reading. This reduces symlink and concurrent-read hazards but is not a complete race-free filesystem snapshot.

## Collector interval

An interval records:
- unique interval ID;
- start/end timestamps;
- collector status;
- reason code, only when supported by collector evidence;
- collector source ID and monitored scope;
- event classes for which coverage is described;
- optional evidence reference.

A reason code describes collector health. It does not prove that a particular file operation was lost.

## Classification

1. Reject unverified or chronologically inconsistent endpoints.
2. Require a strong matching object identity across endpoints. Path equality is not sufficient.
3. If a directly observed modification occurred with established coverage, classify observed_modified.
4. If the endpoints overlap a supported degraded/lost/unknown interval and the same object is established:
   - changed content/metadata → blind_changed;
   - matching endpoint state → baseline_consistent, with an explicit change-and-revert limitation.
5. If endpoints diverge without a supported blind interval or directly observed event, abstain as unattributable.
6. If identity continuity is weak or differs, abstain as unattributable.

## Interpretation limits

- blind_changed bounds a state divergence to an interval; it does not identify an actor, syscall, exact time or causal mechanism.
- baseline_consistent means endpoint equality only.
- unattributable is an intentional safety result, not a system failure.
- Hard-link path records must remain distinct even when object identity is shared.
- The first implementation does not yet perform multi-gap aggregation, full mount-namespace resolution, or a complete journal/metadata transaction analysis. Its inotify collector is best-effort and must not be described as a complete audit trail.


## Evidence-ledger integrity boundary

The JSONL ledger chains records with SHA-256, validates each payload and previous-record hash, and fsyncs each append. This detects accidental edits, partial rewrites and changes to individual records when the expected chain head is retained.

It is **not** an authenticated audit log against an attacker who can rewrite the entire ledger and recompute every hash. For stronger tamper evidence, export and independently preserve the final chain hash (and preferably signed session metadata) outside the monitored host, such as in a separate trusted system. The current CLI does not implement remote anchoring or digital signatures. Concurrent writers to one ledger are not supported.
