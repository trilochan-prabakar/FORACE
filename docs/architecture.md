# Architecture and data flow

## Component view

| Component | Responsibility | Main files |
|---|---|---|
| Sandbox | Synthetic Linux-like configuration and log fixtures | `lab/`, `make_lab.py` |
| Scanner | Safely enumerate regular files, hash content, capture metadata and small text snapshots | `forace/scanner.py` |
| Baseline | Validate/store the file map and root identity | `forace/baseline.py` |
| Trust layer | Generate owner-only HMAC key, sign exact baseline bytes, authenticate before parsing | `forace/auth.py` |
| Detection | Compare file sets/content/metadata and run supported semantic analyzers | `forace/detection.py`, `forace/analyzers.py`, `forace/rules.py`, `rules.yaml` |
| Monitor | Watchdog notifications, event debounce, scans, periodic reconciliation, finding persistence, scan lifecycle capture | `forace/monitor.py`, `cli.py` |
| Observation ledger (V2) | Persist per-scan file hashes/metadata, scoped scan errors, lifecycle status, and audit-linked manifests | `forace/observations.py` |
| Storage | SQLite finding rows and sequential hash-chained audit entries | `forace/store.py` |
| Evaluation | Fresh isolated scenario copies, smart/hash-only comparisons, metrics and CSV/report | `attacks/`, `evaluate.py` |
| Demo | End-to-end R01 demonstration with isolated tamper simulation | `demo.py` |
| Dashboard | Read-only status, finding, audit-event, scan-history, and evaluation views; explicit V3 investigation actions write case evidence and exports | `dashboard.py`, `forace/dashboard_data.py`, `forace/observations.py`, `forace/dashboard_investigations.py` |

## Data flow

```mermaid
flowchart TD
  Lab[Controlled lab tree] --> Scanner[Descriptor-based scanner]
  Baseline[Baseline JSON] --> HMAC[HMAC authentication]
  Key[Owner-only 32-byte key] --> HMAC
  HMAC --> Compare[Comparison engine]
  Scanner --> Compare
  Rules[rules.yaml] --> Semantic[Smart analyzers]
  Compare --> Semantic
  Event[Watchdog notification] --> Debounce[Debounce]
  Timer[Reconciliation interval] --> Scanner
  Debounce --> Scanner
  Semantic --> Finding[Finding object]
  Finding --> Tx[Single SQLite immediate transaction]
  Scanner --> Tx
  Tx --> Runs[scan_runs]
  Tx --> Observations[file_observations + observation_errors]
  Tx --> Findings[findings linked by scan_id]
  Tx --> Audit[audit_log hash chain]
  Runs --> Dashboard[Streamlit dashboard]
  Observations --> Dashboard
  Findings --> Dashboard
  Audit --> Dashboard
  CSV[results.csv] --> Eval[Metrics recalculated by evaluate.py]
  Eval --> Dashboard
  Dashboard -->|explicit case actions| CaseTx[V3 case transaction]
  CaseTx --> Cases[investigations + associations + notes]
  CaseTx --> Audit
  Cases --> Timeline[Comparison and case timeline]
  Timeline --> Export[JSON / HTML / CSV + manifest]
  Export --> Digest[Detached SHA-256 digest]
```

### Initialization

1. `init` resolves and validates the controlled `lab/` directory.
2. `create_baseline` scans every regular file. Any scan error prevents a
   baseline from being created, so an incomplete walk cannot silently be
   trusted.
3. `auth.py` signs the exact JSON bytes with HMAC-SHA256. The key is 32 random
   bytes, created exclusively with mode `0600`.
4. The SQLite schema is initialized, the existing audit chain is verified, and
   a `baseline_initialized` audit event is appended.

When either baseline or signature already exists, replacing trust material
requires `--approve-update`. Existing invalid audit data is checked before the
CLI modifies baseline trust files.

### Monitoring and comparison

The monitor authenticates the baseline and checks that its recorded root
matches the selected lab. Watchdog events are debounced; the handler then
rescans rather than opening the event path directly. A second worker performs
full scans on a configurable interval. Both paths use `compare_scans`.

The scanner uses directory file descriptors and `O_NOFOLLOW` for root, child
directories, and regular files. Metadata and content are read from the same
opened inode. If the inode changes while it is being read, the entry becomes a
scan error. Symbolic links are not traversed. A scan error for a previously
known path suppresses an inferred deletion for that path and descendants.

Smart mode evaluates supported configuration semantics and selected metadata
changes. Hash-only mode reports file additions, deletions, and content changes.
Both modes use SHA-256 content digests; hash-only simply omits semantic rule
analysis and metadata alerts.

### Finding storage and audit

For each scan, the monitor computes finding fingerprints from the finding,
current-file digest, and baseline digest. One `BEGIN IMMEDIATE` transaction
verifies the existing audit chain, inserts the scan lifecycle row, file
observations and scanner errors, inserts any newly active findings with their
`scan_id`, appends finding/clearing audit events, and appends the scan manifest
event. A failure rolls the complete operation back. Invalid chains refuse new
finding and audit appends. Fingerprint de-duplication prevents repeated
Watchdog notifications and reconciliation passes from adding the same finding
for the same state.

The V2 observation ledger stores a row per observed regular file in
`file_observations` and any scoped scanner errors in `observation_errors`.
A deterministic manifest over those rows is included in a `scan_completed`
audit event in the same transaction. Failed scan attempts create a
`scan_failed` event with no invented file observations. The `history` CLI and
Scan History dashboard expose scan details, including file observations and
scanner errors; `verify-evidence` checks foreign keys, orphan records,
manifests, and matching audit events. This is a point-in-time observation
history, not a recording of every transient filesystem state.

### Evaluation and dashboard

`evaluate.py` creates a separate private temporary workspace per scenario. It
copies the source lab, marks the copy, creates a new baseline and HMAC key,
authenticates them, applies one safe simulator, and compares both modes from
the same scan. Temporary scenario copies are removed after each run.

The dashboard's status, findings, audit, scan-history and evaluation data
inspection paths use SQLite read-only connections and verification-only logic;
metrics are recalculated from `results.csv`. An empty audit chain is shown as
empty, not verified. A missing or invalid data source never produces invented
findings. The V3 Investigations workspace is a separate, explicitly write-capable
workflow: it first inspects schema availability read-only, then writes case
creation/updates, scan and finding associations, and analyst notes only when the
operator submits those actions. Each case mutation and its audit event share a
transaction. Export actions write evidence files to the selected output
directory. The dashboard does not run schema migrations; initialize or migrate
the V3 schema with `python -m forace case-list --db <database-path>`.

## Workspace file layout

```text
FORACE/
├── attacks/                  # Isolated synthetic scenarios
├── data/                     # Local baseline, key, signature, SQLite, heartbeat
├── docs/                     # Architecture, security, evaluation, demo and viva
├── forace/                   # Primary application package: scanner, detection, monitor and storage
├── lab/                      # Synthetic Linux-like test tree
├── tests/                    # Phase 1–6 regression and integration tests
├── dashboard.py              # Streamlit read-only dashboard
├── demo.py                   # Repeatable isolated demonstration
├── evaluate.py               # Scenario runner and metric/report generator
├── make_lab.py               # Synthetic sandbox generator
├── results.csv               # Measured Phase 4 scenario output
└── rules.yaml                # R01–R12 rule metadata
```

## V3 investigation layer

The V3 investigation layer is additive and consumes the V2 observation ledger.
It does not duplicate scan evidence or replace the baseline, detector, or
monitor. The modules are:

| Module | Responsibility |
|---|---|
| `forace/investigations.py` | Case lifecycle, scan/finding associations, notes, additive SQLite schema version 5, audit consistency |
| `forace/investigation_analysis.py` | Path-scoped scan comparison and chronological case timeline |
| `forace/investigation_evidence.py` | Source verification, JSON/HTML/CSV export, detached manifest digest, export verification |
| `forace/dashboard_investigations.py` | Local Streamlit case workflow |

Case mutations and their audit events share one SQLite transaction. The
timeline derives transitions only from selected persisted scans. The export
path refuses unverified source evidence and records SHA-256 hashes and byte
sizes for each artifact. See [V3 investigations](v3-investigations.md) for
the data model, workflow, commands and limitations.
