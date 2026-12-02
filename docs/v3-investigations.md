# FORACE V3 — Evidence-Centric Investigation

## Purpose

V3 adds an investigation layer on top of the V2 scan-observation ledger. It
groups existing scans and findings into lightweight cases, reconstructs
observable transitions between selected point-in-time scans, records analyst
notes, and exports a verifiable JSON/HTML/CSV package.

V3 does not replace the V2 scanner, baseline, detection rules, or observation
ledger. The source of truth remains the existing SQLite database and its
audit-linked scan manifests.

## Data model

The migration is additive and advances SQLite `user_version` from the V2 value 4 to 5:

- `investigations`: case identifier, title, description, open/closed status,
  and creation/update timestamps.
- `investigation_scans`: many-to-many association between cases and existing
  `scan_runs`.
- `investigation_findings`: many-to-many association between cases and
  existing findings.
- `investigation_notes`: append-only analyst notes with UTC timestamps.

Case creation, updates, scan associations, finding associations, and notes
are appended to the existing SHA-256 audit chain in the same transaction as
their SQLite writes. The V3 verifier checks the audit chain, foreign keys, and
consistency between case records and their corresponding audit events.
V1/V2 finding and observation rows are not rewritten.

## Cross-scan reconstruction

The comparison engine orders scans by recorded completion time and scan ID.
For two selected scans it compares:

- Content SHA-256.
- Size, mode, UID, GID and nanosecond modification time.
- Paths present in only one observation.
- Scanner errors that prevent a reliable path classification.

A path missing from a later scan is reported as deleted only when that scan
provides sufficient observation coverage for the path. If a scanner error
covers the path (or its parent directory), the result is an observation gap,
not a deletion. Failed scans do not establish absence.

The timeline combines scan lifecycle events, observed file transitions,
scanner errors, stored findings and analyst notes. Event timestamps are the
timestamps recorded by the application; a file transition is bounded by the
two scan times, not assigned an invented exact occurrence time.

## Investigation workflow

Example:

```bash
# Initialize a case
python -m forace case-create --title "SSH configuration investigation" \
  --description "Controlled lab investigation"

# List cases and inspect the returned case ID
python -m forace case-list
python -m forace case-show <case-id>

# Associate the relevant recorded scans before their findings
python -m forace case-add-scan <case-id> 12
python -m forace case-add-scan <case-id> 15
python -m forace case-add-finding <case-id> 7
python -m forace case-note <case-id> --note "Observed the SSH configuration transition."

# Reconstruct and compare
python -m forace timeline <case-id>
python -m forace compare-scans 12 15
python -m forace verify-case <case-id>

# Export and independently check the package
python -m forace export-case <case-id> --output-dir reports/ssh-investigation
python -m forace verify-export reports/ssh-investigation
```

IDs above are examples; use IDs returned by the local database. A finding with
scan provenance can only be added after its source scan is associated with the
case; this keeps the case export internally consistent. The dashboard provides
the same case creation, association, timeline, notes and export workflow under
**Investigations**. The dashboard does not run schema migrations: it checks the
selected database schema through a read-only connection and displays setup guidance
when V3 is not initialized. Once per database, initialize or migrate the V3 schema
from the project root with `python -m forace case-list --db <database-path>` before
using Investigations. After initialization, explicit case actions (create/update a
case, associate scans or findings, and append notes) write to SQLite and the existing
audit chain in transactions. Export actions write the requested evidence package
to the selected output directory. Opening the dashboard and using its status,
findings, history, audit and evaluation views do not perform these writes.

## Export format and verification

A successful export creates:

- `case.json`: structured case, scan, finding, timeline, comparison and
  verification data.
- `report.html`: readable investigation summary and chronology.
- `timeline.csv`: tabular events for external analysis.
- `manifest.json`: SHA-256 and byte-size inventory of the three artifacts.
- `manifest.sha256`: detached SHA-256 digest of the manifest.

Export is refused if the source audit chain, observation ledger, or case
records fail verification. The export verifier checks the detached manifest
digest and each artifact's SHA-256 and byte size. Retain `manifest.sha256`
independently of the export directory if you need to detect replacement of
both the manifest and its contents. The package is not digitally signed and
does not provide an external trusted timestamp or immutable storage.

## Independent audit-chain checkpoints

V3 also provides optional detached checkpoints for the SQLite audit chain:

```bash
python -m forace checkpoint-audit --db data/forace.db --output /mnt/secure-evidence/forace-audit-checkpoint.json
python -m forace verify-audit-checkpoint --db data/forace.db --checkpoint /mnt/secure-evidence/forace-audit-checkpoint.json
```

A checkpoint records the audit row count and hash at that point. Later valid
appends do not invalidate the checkpoint; rewriting or truncating its anchored
prefix does. Store the checkpoint outside the database directory, preferably
on read-only or off-host storage. The checkpoint is an unkeyed SHA-256
fingerprint, not a digital signature or trusted timestamp. If the database
and checkpoint are both replaceable by the same attacker, no independent
assurance remains.

## Security and limitations

- Cases are local and single-user; they do not provide accounts, collaboration,
  access-control management, or remote case hosting.
- The V2 local audit chain remains an unkeyed SHA-256 chain. A capable local
  attacker who can rewrite the database can rebuild it.
- The detached export digest is useful only when retained separately from the
  package. It is not a digital signature.
- The timeline describes persisted observations and findings. Watchdog
  notifications are not a complete raw filesystem event stream.
- Exact changes occurring entirely between scans cannot be reconstructed.
- A timestamp is an observation/application timestamp, not a trusted external
  timestamp authority.
- A partial scan cannot establish absence for a path affected by an error.
- V3 does not expand detection rules. R01-R12 remain unchanged.
- V3 remains a local Linux/WSL controlled-lab investigation tool, not an
  enterprise EDR, SIEM, or general-purpose forensic artefact parser.

## Validation

The V3 tests cover deterministic cross-scan changes, partial-scan uncertainty,
case audit consistency, direct case-record tampering, export verification,
manifest tampering, and refusal to export when source evidence is invalid. The
full repository suite also retains V1/V2 regression coverage and runs on Python
3.11 and 3.12.

The V3.0.0 release commit was validated by GitHub Actions run [#76](https://github.com/trilochan-prabakar/FORACE/actions/runs/46811773629):
**238 tests passed on Python 3.11** and **238 tests passed on Python 3.12**.
The workflow also completed dependency installation, `pip check`, and Python
compilation before running pytest. This is CI evidence for the tested Linux
runners and Python versions, not a claim of exhaustive platform or security
validation.
