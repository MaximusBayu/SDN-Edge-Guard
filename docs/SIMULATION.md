# Logic simulation results

> **This is not the Mininet benchmark.** It is a logic check that runs
> the real detection code (`controller/detector.py`, `ml/features.py`,
> and the trained model) over **synthetic** per-window traffic. It shows
> that the pipeline works end to end and how the two stages behave. It
> does **not** measure real network performance.

Reproduce: `python3 experiments/simulate.py` → `data/sim_results.csv`.

## What was run

Two attack scenarios (SYN burst, carpet bombing across a /24), each with
a legitimate **flash-crowd** window injected as a control, across four
polling intervals (30/10/5/2 s) and two detector modes (rules-only vs
hybrid rules+ML), 5 repeats each. The ARP scenario is validated
separately by the ARP-guard unit logic, not here.

## Result

![FPR and precision](sim_fpr_precision.png)

The informative contrast is **false positives on the flash crowd**:

| Scenario | Detector | Detection rate | Precision | FPR (flash crowd) |
|----------|----------|---------------:|----------:|------------------:|
| SYN burst | rules only | 1.00 | 0.43 | ~0.98 |
| SYN burst | hybrid | 1.00 | 1.00 | 0.00 |
| carpet /24 | rules only | 1.00 | 0.72 | ~1.00 |
| carpet /24 | hybrid | 1.00 | 1.00 | 0.00 |

Reading it: the fast **rule layer catches every attack but also fires on
the legitimate flash crowd** (a surge to one server looks like a
low-destination-entropy flood). The **ML stage is what suppresses those
false positives** — which is exactly the job the two-stage design gives
it. That is a real demonstration of the architecture's logic.

Detection happens within one polling window in every case, so the
`modeled_latency_s` column is just `~0.5 x poll` — a model, not a
measurement.

## Honest limits of this simulation

- **Separable synthetic data.** The stand-in traffic is easy to tell
  apart, so detection rate is 1.00 and hybrid precision is 1.00. Real
  traffic is messier; these are not performance numbers.
- **The ML result is optimistic / partly circular.** The model was
  trained on the *same synthetic generator* that produces these test
  windows, so near-perfect separation is expected. On real captures the
  ML stage will help less cleanly than shown here.
- **No physical measurements.** True latency in seconds, legitimate
  throughput preserved during an attack, controller CPU, and real
  OpenFlow meter behavior are **not** measured here. They require the
  live Mininet/OVS/Ryu VM (see `docs/SETUP.md`), which this run did not
  use.

## What still has to be done on the VM

Run `experiments/run.py` against a live Mininet (its `run_case` hook
needs wiring to the net), capture real flows, retrain the model on those
plus CIC-DDoS2019 / CICIoT2023, and record the physical metrics. Only
those belong in the final report as measured results.
