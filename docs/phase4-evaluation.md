# Phase 4 simulation and evaluation

## Method

`attacks/` contains 20 attack scenarios covering R01–R12 and 10 benign scenarios. The V2 additions include alternate SSH directive syntax, authorized-key options, wget cron text, UID-zero account rows, sudoers additions, systemd changes, SUID metadata, and benign comment/formatting variants. Each module exposes `apply(lab_directory)` and can be invoked with `python -m attacks.<module> <temporary-lab-copy>`. Simulators require a marked `lab/` directory beneath the operating system temporary directory; they refuse the repository's original lab and paths outside the temporary area. Commands such as the R05 URL and R12 service directive are written as configuration text only and are never executed. R10 applies SUID metadata to an inert text file.

`evaluate.py` copies the project lab into a new temporary directory for each scenario, writes a scenario marker, creates a fresh baseline, generates a fresh key, signs the exact baseline bytes, authenticates that baseline, applies one scenario, scans once, then passes that same post-change scan to smart and hash-only detection. Temporary scenario data is removed on context exit. The source lab and existing project baseline are read-only inputs.

Run from the project directory:

```bash
python evaluate.py
```

Use `--output-dir /path/to/output` to choose a results directory. The run writes `results.csv` and `evaluation_report.md` there.

## Metrics

- **Attack scenario detected:** the smart findings contain the expected rule ID for that scenario. The count is scenario-level, not a finding count.
- **Detection rate:** expected-rule-detected attack scenarios divided by attack scenarios.
- **False-negative rate:** attack scenarios missing their expected rule divided by attack scenarios.
- **Benign scenario correctly handled:** the smart findings list is empty.
- **False-positive rate:** benign scenarios with one or more smart findings divided by benign scenarios. This is a scenario-level rate.
- **Hash-only attack detected:** the hash-only mode reports at least one addition, deletion, or content modification. Metadata-only R10 is therefore not detected by hash-only mode.
- **Explanation and ATT&CK coverage:** attack scenarios whose expected-rule finding contains a non-empty explanation or ATT&CK ID, respectively, divided by all attack scenarios, including misses.
- **Rule-wise coverage:** scenarios detecting a rule divided by scenarios evaluated for that expected rule.

The CSV preserves each scenario's expected rule, actual smart findings, actual hash-only findings, and scenario-level success/error flags. The Markdown report derives its totals and rates from those rows.

## Supplemental robustness regression suite

The full pytest suite also exercises implementation edge cases that are not
counted as attack or benign scenarios in the detection-rate calculations.
These include parser formatting variants, metadata-only changes, oversized or
invalid-UTF-8 snapshots, scanner symlink/path handling, file mutation during
reads, unreadable-path observation gaps, trust-file symlink rejection,
audit-chain checkpoint tampering, and export-manifest validation.

These tests are regression checks for specific code paths, not an independent
real-host dataset. They must not be added to the 20/10 scenario denominators or
presented as additional detection-rate evidence. Production effectiveness
still requires separately designed host snapshots and operational trials
under a documented authorization and privacy process.



## Corpus construction and rule-tuning disclosure

The 20 attack and 10 benign scenarios are a **synthetic regression corpus**,
not an independently held-out benchmark. The scenarios exercise the supported
R01–R12 rule set and selected syntax/formatting variants. The rules and corpus
were developed within the same project workflow; the current repository does
not provide a dated, independently sealed corpus proving that every scenario
was authored before the corresponding detector rule. We therefore do not
claim protection from rule-to-corpus tuning or independent generalization.

The evaluation runner does provide narrower reproducibility controls:
each scenario starts from a fresh copy of the synthetic lab, receives a newly
generated baseline and HMAC key, is authenticated before modification, and is
evaluated from the same post-change scan in smart and hash-only modes. Scenario
outputs are recorded individually and aggregate metrics are recalculated from
the generated rows. These controls prevent cross-scenario contamination and
make the comparison repeatable; they do **not** make the corpus independent.

A stronger future evaluation should define and freeze an additional scenario
set before implementing or adjusting the corresponding detection logic, keep
the expected outcomes separate during development, and ideally include
authorized real-host snapshots reviewed by an independent evaluator. Until
that work is completed, present the published numbers only as results on the
current synthetic regression corpus.

## Experimental limits

The corpus remains deliberately synthetic: 20 attack scenarios exercise R01–R12 with selected syntax variants, alongside 10 benign edits. It is a repeatable regression corpus, not a representative sample of production host activity. R05 uses a static list of suspicious command markers. These results measure the current rule implementation against its own supported scenarios; they are not a real-world effectiveness estimate. The synthetic account/key/service/log data is not usable on a host, and no crontab or service command is executed. Every scenario starts from a fresh copy and a newly authenticated baseline, so one scenario cannot contaminate another.

## Actual V2 results

The expanded 30-scenario evaluation is exercised by the V2 test suite. The measured corpus results are:

- Smart mode detected **20/20 attack scenarios** (1.000 scenario-level detection rate; 0 false negatives).
- Smart mode handled **10/10 benign scenarios** without alerts (0.000 scenario-level false-positive rate).
- Hash-only mode detected **18/20 attack scenarios**. The two metadata-only SUID cases (R10 and V2A08) do not change content hashes.
- Hash-only mode alerted on **9/10 benign scenarios**; the timestamp-only B04 case does not change the content hash.
- All expected-rule findings contain an explanation and ATT&CK mapping.

These results are limited to this synthetic regression corpus. They are not a real-world detection-rate estimate. The generated CSV and Markdown report should be produced with the evaluation command when a local results artifact is required.
 
## Evaluation scope note

The V2 corpus expands the published scenario set to 20 attacks and 10 benign edits. It adds targeted syntax and formatting variants while retaining the original R01–R12 scenarios. Symlink replacement, recurring attacks, temporary-file handling, sudoers include directives, and rsync command lookalikes remain covered only by focused regression tests where present; they are not claimed as part of the scenario metrics. Do not interpret the existing CSV as a measurement of those additional cases.
