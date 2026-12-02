# FORACE V4

**Identity-Continuity-Aware Forensic Classification of Filesystem State Across Telemetry Blind Intervals**

FORACE V4 is a research prototype for a narrow forensic question: after filesystem telemetry becomes incomplete, what can safely be said about the state of each filesystem object when it is observed again?

It combines explicit collector-health intervals, verified file observations, filesystem object identity, separate namespace-entry records, and conservative evidence classification. It deliberately abstains when identity continuity cannot be established.

> **Research status:** implementation baseline, not a validated security product and not a claim of globally unprecedented novelty. The full text of the 2026 Hybrid FIM paper remains an unresolved prior-art check. See [research/novelty-boundary.md](docs/research/novelty-boundary.md).

## Evidence states

| State | Meaning |
|---|---|
| `observed_modified` | A change was directly observed during a period with established collector coverage. |
| `baseline_consistent` | Pre-gap and post-gap verified states match for the same identified object. This cannot rule out a change-and-revert. |
| `blind_changed` | The same object is established, its verified state differs, and the divergence is bounded to a recorded blind interval. |
| `unattributable` | Identity continuity or evidence coverage is insufficient; prior-object history is not attached. |

A state is an evidential classification, not an assertion about an actor, exact syscall, or exact change time.

## Quick start

Requires Python 3.10+.

```bash
cd v4
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
python -m forace_v4.cli demo
python -m forace_v4.cli watch ./forace-lab --duration 60 --output results/live-watch.jsonl
python -m forace_v4.cli verify-ledger results/live-watch.jsonl
python -m forace_v4.cli simulate-telemetry --events 1000 --capacity 64 --drain-every 128 --seed 7
python -m forace_v4.cli probe-identity /path/to/disposable-ext4-test-volume --iterations 5000
```

On Windows PowerShell activate with `.venv\\Scripts\\Activate.ps1`. The synthetic classifier/evaluation engine is portable; the live identity adapter and no-follow observer are Linux-oriented.

## Repository layout

- `src/forace_v4/models.py` — typed evidence, identity, observation and interval models.
- `src/forace_v4/identity.py` — Linux filesystem identity acquisition, including best-effort inode generation.
- `src/forace_v4/identity_probe.py` — bounded inode-reuse/generation probe that cleans up its own temporary files.
- `src/forace_v4/inotify.py` — recursive Linux inotify event collection and queue-overflow recognition.
- `src/forace_v4/observer.py` — safe regular-file observation and SHA-256 state.
- `src/forace_v4/classifier.py` — deterministic four-state evidence classifier.
- `src/forace_v4/ledger.py` — fsynced JSONL evidence ledger with hash-chain verification (external anchoring is required against full-ledger rewrite).
- `src/forace_v4/scenarios.py` — controlled synthetic ground-truth scenarios.
- `src/forace_v4/evaluation.py` — metrics and baseline comparisons.
- `src/forace_v4/telemetry.py` — seeded event generation and bounded-queue loss simulation.
- `tests/` — unit and regression tests.
- `docs/` — research model, architecture, experimental protocol, inotify adapter guide, telemetry simulator assumptions and limitations.

## Important identity caveat

The initial live-observation adapter targets Linux. It records device, inode and mount context, and attempts to obtain inode generation using `FS_IOC_GETVERSION`. The ioctl may be unavailable, unsupported by the filesystem, blocked, or unsuitable in a particular environment. When generation is missing, identity is marked weak; the classifier must not treat device+inode alone as durable proof across a blind interval. A returned generation makes the tuple stronger for this prototype, not mathematically unique or permanent: generation values may be finite, reused or affected by filesystem-specific semantics.

The prototype does not yet claim support for every filesystem, mount namespace, network filesystem, overlay filesystem, or Windows. The synthetic evidence engine is portable; live identity guarantees are not.

## Research workflow

1. Read [the research question and hypotheses](docs/research/research-design.md).
2. Read [the evidence and identity model](docs/architecture/evidence-model.md).
3. Run tests and the synthetic demo.
4. Run the evaluation harness and preserve raw outputs.
5. Add real Linux/ext4 experiments only after validating the host filesystem and ioctl behavior.
6. Report coverage, abstentions, false attribution and performance together.

## Safety and scope

- No kernel module, eBPF program, privileged operation, or destructive filesystem test is included.
- The live observer reads regular files and does not follow symlinks.
- The synthetic scenarios are the default evaluation path.
- Do not run tests against production system paths.
- This project is a research prototype, not an incident-response replacement.

## Current limitations

- The initial Linux inotify adapter is included, but it is a research collector rather than a complete forensic audit source.
- The synthetic harness supplies ground truth; the live inotify adapter still needs controlled loss-injection and filesystem-specific validation.
- Inode-generation retrieval is best-effort and platform/filesystem dependent.
- The first classifier version handles one pre-gap and one post-gap observation per object/entry. Multi-gap temporal aggregation is future work.
- Hash equality proves endpoint content equality only, not absence of intermediate changes.
