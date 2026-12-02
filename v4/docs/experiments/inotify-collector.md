# Linux inotify collector

## Purpose

The first live collector adapter uses Linux inotify to observe filesystem namespace and file-state events under a controlled directory tree. It is deliberately unprivileged and does not load kernel modules or attach eBPF programs.

## Run

Use a disposable lab directory, not system directories or production data:

~~~bash
mkdir -p ./forace-lab/subdir
printf 'baseline\\n' > ./forace-lab/subdir/example.txt

python -m forace_v4.cli scan ./forace-lab
python -m forace_v4.cli watch ./forace-lab --duration 60 --output results/live-watch.jsonl
python -m forace_v4.cli verify-ledger results/live-watch.jsonl
~~~

While the watch command is running, use a second terminal to modify, rename, chmod, create and delete files inside the lab tree. Keep a separate manual record of each action and its time. Do not generate destructive workloads against valuable files.

## Coverage and abstention rules

- The collector recursively watches existing directories and does not follow symlink directories.
- If queue overflow (IN_Q_OVERFLOW) is observed, the session is marked lost. Because inotify does not report the exact first dropped event, the interval begins at the last trusted event before loss detection (or watch start if none was seen) and ends after the closing inventory. This is a conservative lower bound, not an exact first-drop timestamp.
- A directory created or moved into the tree requires a new watch. Events may occur before the new watch is installed, so the current version marks the session uncertain rather than claiming complete coverage.
- The closing inventory is taken while the watcher remains active. If events occur during that non-atomic scan, the session is marked uncertain.
- If the baseline inventory is incomplete or activity occurs while establishing it, the run aborts instead of claiming a clean baseline.
- If the closing inventory is incomplete, its loss evidence is retained in the ledger but not used to make per-object blind-change classifications.
- The collector only calls a change observed_modified when a relevant file event and a changed verified endpoint state agree while coverage remains established.

## Event semantics and limits

Inotify events are not a forensic audit trail. They do not identify the process, user, executable, syscall arguments or causal chain. Event coalescing and queue overflow are possible. Some filesystem activity may not be represented as expected on network, overlay or unusual filesystems. The adapter currently treats an observed queue overflow as a session-wide blind interval rather than guessing which object lost which event.

The observer hashes regular files and records selected metadata. It does not create an atomic filesystem snapshot. The before/after scan comparison is therefore a controlled experiment aid, not a transactionally consistent snapshot mechanism.

## Recommended controlled experiment

1. Record kernel, filesystem, mount options and inotify limits.
2. Run the watch against a quiet disposable ext4 test directory.
3. Modify a file, chmod it, rename it, add a hard link, and replace a pathname.
4. Repeat while creating a new subdirectory; expect session-wide uncertainty in this prototype.
5. In a separate run, deliberately stress the inotify queue only in a disposable VM and check whether IN_Q_OVERFLOW is reported. Do not assume overflow occurred unless the ledger records it.
6. Compare the ledger with an independently recorded ground-truth action log.
7. Report event count, overflow/uncertainty flags, strong-identity coverage, abstentions and false attribution—not just accuracy.

## Not yet implemented

- Actor/process attribution.
- eBPF or fanotify adapters.
- Exact per-object accounting of lost events.
- Multi-gap aggregation and recovery checkpoints.
- Atomic snapshots or filesystem journal replay.
- Empirical performance claims across filesystems.