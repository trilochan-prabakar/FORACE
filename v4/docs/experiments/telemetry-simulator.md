# Synthetic telemetry-degradation harness

## Purpose

The bounded-queue simulator supplies repeatable, known-ground-truth event loss for classifier and reconciliation experiments. It allows queue capacity, drain cadence, random seed and event volume to be varied independently.

## Run

~~~bash
python -m forace_v4.cli simulate-telemetry \
  --events 1000 \
  --capacity 64 \
  --drain-every 128 \
  --seed 7 \
  --output results/telemetry-sim.jsonl

python -m forace_v4.cli verify-ledger results/telemetry-sim.jsonl
~~~

The output records the delivered events, dropped events, queue-overflow intervals and a chained ledger summary.

## Model

- A finite queue accepts events until its capacity is reached.
- Events arriving while the queue is full are dropped.
- The queue drains every configured number of arrivals.
- A loss interval begins at the first dropped event and ends when the simulated queue drains.
- A later overflow after recovery creates a separate interval.
- Event order is validated; timestamps must be nondecreasing.

## Interpretation

This is a deterministic abstraction, not a reproduction of the Linux kernel's exact inotify queue implementation, scheduling, coalescing or overflow semantics. Do not combine simulator results with live inotify results as if they came from one measurement population.

Use the simulator to test whether the evidence engine handles known loss intervals and repeated recovery cycles. Use the live adapter and controlled VM experiments to test whether actual collector loss is detected and recorded as expected.
