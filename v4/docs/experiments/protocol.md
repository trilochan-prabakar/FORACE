# Experimental protocol

## Stage A — deterministic synthetic tests

Run from v4/:

~~~bash
python -m pip install -e ".[dev]"
pytest -q
python -m forace_v4.cli evaluate
python -m forace_v4.cli demo --output results/demo-ledger.jsonl
python -m forace_v4.cli verify-ledger results/demo-ledger.jsonl
~~~

The harness currently includes same-object change, same-object endpoint consistency, same-path replacement with a new generation, missing generation, unexplained divergence and directly observed modification.

The synthetic accuracy number is only a correctness check of the current scenario set. It is not a real-world performance claim.

## Stage B — Linux filesystem characterization

Before live experiments, record:

~~~bash
uname -a
findmnt -T /path/to/test-volume -o SOURCE,FSTYPE,OPTIONS,TARGET
stat -f -c '%T' /path/to/test-volume
~~~

Run only on a disposable test volume and non-sensitive files. Verify whether the filesystem supports the inode-generation ioctl and record failures. Never silently replace missing generation with a supposedly durable device/inode identity.

## Stage C — controlled identity scenarios

On a disposable ext4 volume:
1. Create and observe a regular file.
2. Rename it without changing its inode.
3. Add/remove a hard link and preserve both namespace-entry records.
4. Delete and recreate a file at the same path.
5. Exercise inode reuse in a bounded repeated create/delete workload.
6. Record generation values and test whether the identity tuple separates old and new objects.

Do not claim inode reuse was tested unless the experiment actually observes reuse.

## Stage D — telemetry degradation

Use a deterministic event simulator initially. Inject:
- queue overflow;
- collector stop/restart;
- explicit scan pause;
- ring-buffer loss;
- unknown loss.

Each injected interval must be logged with source, timestamps, scope, event classes and a ground-truth reference. Do not infer a reason from a file diff.

## Stage E — comparative evaluation

Compare path-only, content-only, device/inode-only and proposed identity-aware classification. Report:
- per-state confusion matrix;
- false continuity attribution;
- false blind_changed classification;
- abstention rate;
- identity coverage (fraction with strong generation);
- processing time and memory;
- results per scenario family.

Publish raw scenario records and environment metadata with the summary. Never report only aggregate accuracy.
