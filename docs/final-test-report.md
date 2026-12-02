# Phase 6 final audit and verification report

## FORACE V3 hardening CI verification — 2026-12-02

The V3 hardening changes were validated on commit
`dbe60854316b381a4f456dbdb744539aeb3edbca` by GitHub Actions run
[#102](https://github.com/trilochan-prabakar/FORACE/actions/runs/46902041895).

| Platform | Python 3.11 | Python 3.12 |
|---|---:|---:|
| Ubuntu 22.04 | **245 passed** | **245 passed** |
| Ubuntu 24.04 | **245 passed** | **245 passed** |

All four jobs passed dependency installation, `pip check`, Python compilation,
the complete pytest suite, and a localhost Streamlit HTTP health-endpoint smoke
test. The smoke test confirms the dashboard process starts and serves its
health endpoint in these CI environments; it does not establish production
deployment readiness or test every Linux distribution.

The new regression coverage includes bounded scanner snapshots during file
growth, no-follow reads for baseline/signature trust files, detached audit
checkpoint creation and prefix-tampering detection, CLI checkpoint round trips,
and strict detached export-manifest validation. Existing V1/V2/V3 regression
coverage remains enabled.

Detection evaluation remains limited to the documented synthetic corpus
(20 attack and 10 benign scenarios). The 245 passing tests are software
regression evidence, not real-world detection-rate evidence.

---

## FORACE V2 hardening CI verification — 2026-11-27

The hardened V2 branch was validated on commit
`3a3d3581968a1faf09860db0d173ee78c06e82b3` by the two-job GitHub Actions
matrix: [workflow run 45888277509](https://github.com/trilochan-prabakar/FORACE/actions/runs/45888277509).

| Check | Python 3.11 | Python 3.12 |
|---|---:|---:|
| Dependency lock installation | Passed | Passed |
| `pip check` | Passed | Passed |
| Python compilation | Passed | Passed |
| Full pytest suite | **225 passed in 7.39s** | **225 passed in 8.76s** |

The regression suite includes orphaned observation rejection, V1-to-V3
migration compatibility, atomic scan/finding persistence, partial-scan
finding preservation, finding-to-scan provenance, detailed scan-history
loading, CLI verification exit codes, deterministic evaluation artifact
comparison, and dashboard scan provenance display.

Evaluation remains limited to the documented synthetic corpus: 20/20 expected
attack scenarios detected in smart mode, 0/10 benign smart alerts, 18/20
hash-only attack detections, and 9/10 benign hash-only alerts. These are not
production detection-rate estimates.

These checks validate the repository on the two Python versions above. They do
not establish production-host coverage, live network service startup in every
environment, or protection against an attacker who can rewrite the complete
local database. Scan observations remain point-in-time evidence.

The older Phase 6 results below remain historical and are retained without
rewriting their original dates or claims.

---


**Historical run date:** 2026-11-01
**Scope:** Phase 1–5 code audit, Phase 6 security hardening and documentation.
**Project data:** no project baseline, signature, key, lab file, database row, or
`results.csv` was intentionally changed by Phase 6 verification. Evaluation
output was written under `/tmp/forace-phase6-final/`; test databases
and demo workspaces used temporary directories.

> Historical verification snapshot: the detailed checks and machine-state
> observations in this report were recorded on 2026-11-01. They are retained
> as historical evidence and must not be treated as current installation
> instructions or as a description of another user's fresh clone. For current
> defaults and setup, follow the repository README. No current full-suite
> result is asserted by this historical report.

## Final verification results

| Check | Command or evidence | Result |
|---|---|---|
| Complete suite | `python -m pytest -q` | Historical result from 2026-11-01: 103 passed; not a current release-validation result |
| Python compilation | `python -m compileall -q forace attacks tests dashboard.py demo.py evaluate.py make_lab.py` | Passed; exit 0 (historical pre-refactor run) |
| Scanner script | `python -m pytest -q tests/test_scanner.py` | 7 files scanned, 0 errors |
| Scanner tests | Included in full suite; descriptor traversal, static symlinks, symlink swap, and `..` path escape covered | Passed |
| Baseline script | `python -m pytest -q tests/test_baseline.py` | Temporary baseline save/load and overwrite protection passed |
| HMAC tests | `tests/test_phase3_auth.py` in Phase 3 focused run | Passed; temporary key/signature fixtures verified, malformed/tampered/missing trust rejected |
| Database/audit tests | Phase 3 focused run and `tests/test_store.py` | Passed; schema, repeatable initialization, write-path symlink refusal, hash-chain integrity and fail-closed append covered |
| Smart detection | `python -m pytest -q tests/test_phase2.py` | **21 passed** |
| Phase 3 auth/audit/database | `python -m pytest -q tests/test_phase3_auth.py tests/test_phase3_audit.py tests/test_store.py` | **24 passed** |
| Evaluation framework | `python evaluate.py --output-dir /tmp/forace-phase6-final` | 16 scenarios executed; report and CSV generated |
| Raw evaluation cross-check | Recounted `/tmp/forace-phase6-final/results.csv` and compared with dashboard metric loader | 12/12 expected smart attack detections; 0/4 smart benign alerts; 11 hash-only attack detections; 3 hash-only benign alerts; counts agree |
| Dashboard | Streamlit AppTest on Overview, Findings, Evaluation, and Integrity; includes missing database case | All pages rendered without application exceptions |
| Live Streamlit startup | `streamlit run dashboard.py --server.headless=true --server.address=127.0.0.1 --server.port=8501` | Could not start: workspace denied `socket.socket()` with `PermissionError: Operation not permitted`. A direct Python socket test failed the same way, identifying an environment restriction before app binding. |
| Demo | `python demo.py` | R01 detected; audit valid before isolated tamper, invalid after; temporary workspace cleaned |

### Measured evaluation

- Smart expected-rule detection: **12 / 12 attacks** (100%); false negatives:
  **0 / 12** (0%).
- Smart benign handling: **4 / 4**; scenario-level false-positive rate:
  **0 / 4** (0%).
- Hash-only attack scenarios with content changes: **11 / 12** (91.7%). R10 is
  metadata-only.
- Hash-only benign scenarios with alerts: **3 / 4** (75%).
- Explanation coverage: **12 / 12**; ATT&CK mapping coverage: **12 / 12**.
- Rule coverage: R01 through R12 each detected in its one synthetic scenario.

The exact definitions and raw scenario details are in
[phase4-evaluation.md](phase4-evaluation.md). These results apply only to the
included synthetic scenarios.

## Current project data status

Observed from the actual project paths after verification:

- SQLite database: accessible; findings table contains 0 rows.
- Baseline HMAC: **failed** because `data/baseline.key` is missing.
- Audit chain: **empty**, with 0 records; no records were available to verify.
- Monitor: not running; no heartbeat file is present.
- Evaluation CSV: available and loaded.
- `python -m forace verify --lab lab --mode smart` and the same command
  with `--mode hash-only` both exit 1 with the missing-key error. This is
  expected fail-closed behavior, not a detection result.
- The project baseline/key/signature were not reinitialized. Safe options are
  restoring the original key or following the explicit backed-up
  `--approve-update` recovery in the [README](../README.md#safe-recovery-for-the-missing-baseline-key).

## Code audit findings and actions

1. **Audit append on invalid history:** fixed. Appenders validate the complete
   chain inside `BEGIN IMMEDIATE`; monitor startup refuses an invalid chain;
   missing audit schema is not silently recreated; a missing/corrupt chain
   returns structured error state.
2. **Unsafe initialization order:** fixed. CLI checks an existing database
   chain before changing trust files, requires explicit approval when either
   baseline or signature exists, validates an existing key before replacement,
   and refuses a symbolic-link SQLite write path.
3. **Scanner symlink/path race:** fixed. Scans walk from directory file
   descriptors, open files with `O_NOFOLLOW`, use the same inode for metadata
   and bytes, detect concurrent content changes, and reject parent traversal
   in `scan_file()`.
4. **Dashboard missing-database crash:** fixed. Audit verification reports
   missing paths and symlink loops as errors; findings/audit readers handle a
   database disappearing between status and data reads. AppTest covers a
   selected missing database.
5. **Test side effects:** fixed. The root database schema test uses `tmp_path`
   instead of initializing the project database during pytest collection.

The simulation helpers still assume their marked `tempfile` workspace is
private to the current run. A hostile same-user process racing that private
directory is outside the project threat model. The audit chain has no external
trusted checkpoint, and a privileged attacker able to rewrite the full
database can rebuild it.

## Dashboard startup finding

The failure occurs when Streamlit asks the OS for a socket, before the app can
serve HTTP. The workspace runs on WSL2 Linux, and a standalone Python socket
creation/bind also returns `EPERM`. Therefore the server limitation is an
environment restriction; AppTest demonstrates page execution only and is not
reported as proof of live HTTP operation.

On a normal local WSL2 environment, start it from the project root with:

```bash
source venv/bin/activate
streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8501
```

Then open `http://localhost:8501`. This workspace could not verify that network
startup command because socket creation is blocked.

## Representative working-tree layout from the Phase 6 run

This is the local working-tree layout recorded during that historical run. It
includes generated directories such as `data/` and `lab/`, which are created
locally and are not committed to the repository.

```text
FORACE/
├── attacks/                         # 12 synthetic security changes + 4 benign scenarios
├── data/                            # Local per-installation trust files and SQLite database
├── docs/
│   ├── architecture.md              # Component design and architecture diagram
│   ├── data-flow.md                 # Baseline, monitor, evaluation, dashboard flows
│   ├── demo-guide.md                # Timed demo, expected output, screenshots, talking points
│   ├── detection-rules.md           # R01–R12 scope and ATT&CK references
│   ├── final-test-report.md         # This report
│   ├── phase2-detection.md          # Analyzer behavior and limits
│   ├── phase3-security.md           # Monitoring, HMAC, audit, CLI details
│   ├── phase4-evaluation.md         # Method, metric formulas, measured results
│   ├── phase5-dashboard-demo.md     # Dashboard operation and screenshots
│   ├── security-design.md           # Threat model, HMAC, hash chain, recovery
├── forace/                  # Scanner, trust, detection, monitor, SQLite, dashboard data
├── lab/                             # Synthetic Linux-like files only
├── tests/                           # Unit, integration, and regression tests from Phases 1–5
├── README.md                        # Setup, operation, recovery, CLI reference
├── dashboard.py                     # Streamlit local dashboard
├── demo.py                          # Isolated repeatable demonstration
├── evaluate.py                      # Isolated scenario evaluation and metric generation
├── make_lab.py                      # Synthetic sandbox creation
├── requirements.txt                 # Python dependencies
├── results.csv                      # Existing measured Phase 4 rows
└── rules.yaml                       # R01–R12 rule definitions
```

`tests/test_store.py` is the isolated schema test. The 103-test result above is retained only as a historical snapshot. Run the current suite from the repository root with `python make_lab.py && python -m pytest -q`; this report does not claim a fresh full-suite result.


## Final-pass validation note (2026-11-17)

The final-pass working environment for that earlier report did not have `watchdog` or `streamlit` installed, and outbound package installation was unavailable. The focused regression and core integration set passed **129 tests** when run with a temporary watchdog API stub; one real-watchdog observer test was deselected because the real package was unavailable. The Streamlit AppTest modules could not be collected. Compilation completed successfully. Those results predate the FORACE package refactor; see the current validation report for this refactor's checks.
