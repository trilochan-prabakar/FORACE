# Data flow

## Baseline creation

```text
lab tree -> safe scanner -> validated JSON baseline -> HMAC-SHA256 signature
                                          key -> owner-only local file
```

The scanner opens regular files relative to directory descriptors beneath the
resolved root, refusing symlinks and parent traversal. It captures hashes,
metadata, and bounded text snapshots. Any scan error aborts baseline creation.
The HMAC covers the exact serialized JSON bytes. Verification authenticates
those bytes before parsing them; an unauthenticated baseline is not used.

## Monitor path

```text
Watchdog event ──> debounce ──┐
                              ├──> safe scan ──> compare to trusted baseline
periodic timer ───────────────┘                       │
                                                     v
                                     findings + file observations + errors
                                                     │
                                      BEGIN IMMEDIATE transaction
                                        ├── scan_runs + manifest rows
                                        ├── findings linked by scan_id
                                        ├── finding / clearing audit events
                                        └── scan_completed audit event
```

Events are hints to rescan; they are not persisted as a complete raw event
stream. Findings, their `scan_id` provenance, file observations, scanner errors,
and the scan manifest are committed together. This prevents a partially written
scan from leaving findings without their corresponding scan record. The periodic scan reduces dependence on notification delivery. If a
known path cannot be scanned, the detector avoids treating that path as
deleted. Baseline authentication and audit-chain validity are checked before
the monitor operates; invalid audit data blocks appends.

## Evaluation path

Every scenario receives a new temporary directory, copied `lab/`, isolation
marker, baseline, random HMAC key, and signature. The simulator writes only to
that copy. One post-change scan is passed to smart and hash-only comparison so
the mode comparison sees identical inputs. `calculate_metrics` derives
scenario-level rates and per-rule coverage from actual returned rows, then
`evaluate.py` writes CSV and Markdown output. No results are inserted into the
project database.

## Dashboard path

The dashboard's status, findings, audit, scan-history and evaluation views
inspect configured local files and SQLite through read-only connections;
baseline, observation and audit code verifies rather than repairs stored state.
Evaluation metrics are recalculated from `results.csv`. Missing or invalid
sources produce explicit status/error UI; no example findings are added to make
the screens look populated.

The V3 Investigations workspace is a distinct, explicitly write-capable path.
It first checks the selected database's V3 schema through a read-only connection.
The dashboard does not perform migrations: initialize or migrate the schema from
the project root with `python -m forace case-list --db <database-path>`.
After setup, submitted case creation/updates, scan and finding associations, and
analyst notes write to SQLite in transactions with corresponding events in the
existing audit chain. Export actions write JSON, HTML, CSV, and manifest files
to the operator-selected output directory. Merely opening the dashboard or
viewing the read-only sections does not perform these writes.

## V3 investigation path

```text
V2 scan_runs + file_observations + observation_errors
                    |
          selected scans in a case
                    |
       deterministic adjacent-scan diff
                    |
       timeline + findings + analyst notes
                    |
     source audit / manifest / case verification
                    |
        JSON + HTML + CSV + SHA-256 manifest
                    |
          detached manifest digest
```

Case records, associations and notes are written only after explicit operator
actions, with corresponding hash-chained audit events in one transaction.
Comparisons use only the selected point-in-time observations. A path covered by a scanner error is
reported as an observation gap, not a confirmed deletion. The export verifier
checks each artifact against the manifest and the manifest against its
detached digest. Keep that digest separately; the export is not digitally
signed and has no external trust anchor.
