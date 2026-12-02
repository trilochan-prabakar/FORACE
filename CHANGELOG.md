# Changelog

All notable FORACE changes are documented here.

## Unreleased — V3 hardening

### Security and reliability
- Bound scanner text-snapshot memory even when a file grows while being read.
- Reject symbolic links and non-regular files when loading baseline and detached-signature trust material.
- Add detached audit-chain checkpoints that detect rewriting or truncation of an anchored prefix when retained separately from the database.
- Tighten investigation-export verification by validating the exact detached digest format and manifest file metadata.

### Validation
- Add regression tests for file-growth snapshot bounds, trust-file symlink rejection, audit checkpoint creation/verification/tampering, CLI checkpoint commands, and malformed export digests.
- Expand CI to Ubuntu 22.04 and 24.04 with Python 3.11 and 3.12.

## 3.0.0 — 2026-12-02

### Added
- Lightweight investigation cases grouping existing scans, findings, and append-only analyst notes.
- Audit-chain events for case creation, metadata updates, scan/finding associations, and analyst notes.
- Deterministic cross-scan comparison of content hashes and selected metadata.
- Explicit observation-gap classification so failed or error-covered paths are not misreported as deletions.
- Case timelines combining scan lifecycle events, file transitions, scanner errors, findings, and analyst notes.
- Verified case exports in JSON, HTML, and CSV with an artifact manifest and detached SHA-256 digest.
- CLI commands for case management, timeline reconstruction, scan comparison, case verification, export, and export verification.
- Dedicated Streamlit Investigations workspace.
- Additive SQLite schema version 5 (from V2 schema version 4); V1/V2 records are preserved and R01-R12 are unchanged.

### Security and limitations
- Export is refused when the source audit chain, observation ledger, or investigation records fail verification.
- Export verification detects artifact or manifest changes when the detached digest is retained independently.
- The export is not digitally signed and has no external timestamp or immutable storage.
- Timelines describe point-in-time observations and do not reconstruct transient changes between scans.


## 2.0.0 — 2026-11-27

### Added
- MIT License and README license section.
- Persistent scan lifecycle history with completed, completed-with-errors, and failed states.
- Per-file SHA-256 and selected metadata observations for each completed scan.
- Path-scoped scanner error records, preserving partial observation status.
- Deterministic observation manifests linked to the existing SHA-256 audit chain in the same SQLite transaction.
- Read-only observation verification through `python -m forace verify-evidence`.
- Scan history through `python -m forace history --limit 50` and a new Scan History dashboard page.
- Bounded watchdog event de-duplication cache and visible partial-scan error status.
- Expanded isolated evaluation corpus: 20 synthetic attack scenarios across R01–R12 and 10 benign edits.
- V2 migration, orphan-observation integrity, atomic scan/finding persistence, monitoring, evaluation-artifact, and dashboard regression tests.
- Per-file observation and scanner-error details in the Scan History dashboard.
- Pinned direct dependencies, a resolved Linux dependency lock, and Python 3.11/3.12 CI coverage.

### Compatibility
- Existing V1 findings, baseline HMAC authentication, R01–R12 rules, audit chain, and CLI operations are retained.
- The V2 observation schema is additive and advances `PRAGMA user_version` to 3; the latest migration adds nullable `findings.scan_id` provenance while preserving V1 rows.
- The checked-in `results.csv` now represents the 30-scenario V2 corpus.

### Limitations
- Scan observations describe point-in-time states; they do not prove every transient state between scans.
- The audit chain is local and tamper-evident, not externally timestamped or immutable against an attacker who can rewrite the complete database.
- Synthetic evaluation results are not real-world detection-rate estimates.
