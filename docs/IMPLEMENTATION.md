# How SDN Edge Guard works

This document explains the implementation module by module: what each
file does, how data flows from a packet on the wire to a drop rule, and
how the experiment harness turns that into the numbers in the report. It
complements the high-level overview in the [README](../README.md) and the
run instructions in [SETUP.md](SETUP.md).

Everything here runs inside Mininet on a single VM with no route to the
internet. It is a defensive lab, not a production appliance.

---

## 1. The big picture

```
          data plane (Mininet + Open vSwitch)                control plane (Ryu)
  ┌───────────────────────────────────────────┐      ┌──────────────────────────────┐
  │  users 10.0.1.x   bots 10.0.2.x            │      │  edge_guard.py (the app)     │
  │        │               │                   │      │   1 stats collector          │
  │     ┌──┴───┐       ┌────┴───┐   flow stats │─────▶│   2 rule layer  detector.py  │
  │     │  s1  │───────│   s2   │──────────────│      │   3 ML confirm  ml/*          │
  │     └──┬───┘ edge  └────┬───┘ core         │      │   4 mitigation (meter/drop)  │
  │        │               │        packet-in  │─────▶│   5 ARP guard   arp_guard.py │
  │   victim servers 10.0.0.x /24              │◀─────│  meter / drop / arp-block     │
  └───────────────────────────────────────────┘ rules└──────────────────────────────┘
```

The controller never sits in the data path. It *watches* the switches
over two channels — periodic flow statistics and `packet-in` events for
ARP — and *pushes back* OpenFlow rules (rate-limit meters, drop rules,
ARP blocks). That separation is what makes SDN suitable for automatic
defense: one controller sees every switch and can install a rule in
hundreds of milliseconds.

The pipeline has two stages on purpose. Stage 1 (rules) is cheap enough
to run on every poll and raises an alert within one interval. Stage 2
(ML) is the slower, more accurate check that decides whether to actually
drop. Between the two, a temporary rate-limit "brake" holds the
suspicious traffic back so nothing is committed before the ML confirms.

---

## 2. The data plane — `topology/edge_guard_topo.py`

Builds a two-switch Mininet network that looks like a small ISP edge:

| Role | Hosts | Subnet | Attached to |
|------|-------|--------|-------------|
| Legitimate users | `usr1`–`usr4` | `10.0.1.0/24` | edge switch `s1` |
| Attack bots | `bot1`–`bot3` | `10.0.2.0/24` | edge switch `s1` |
| Victim servers | `srv1`–`srv4` | `10.0.0.0/24` | core switch `s2` |

The victim block is a full `/24` so that carpet-bombing — traffic spread
across many destination addresses in one subnet — has somewhere to
spread. Both switches run OpenFlow 1.3 against Open vSwitch and connect
to the Ryu controller on the standard port.

---

## 3. Module 1 — the flow-stats collector

Inside `controller/edge_guard.py`, a green thread (`hub.spawn`) sends an
`OFPFlowStatsRequest` to every connected switch once per `EG_POLL`
seconds. The reply handler `stats_reply` turns each flow entry into a
tuple:

```python
(src_ip, dst_ip, packets_this_interval, interval_seconds)
```

`packets_this_interval` is a **delta**, not OpenFlow's raw `packet_count`.
OpenFlow reports `packet_count` as a cumulative counter (total packets
since the flow was installed), so the controller remembers each flow's
previous count and subtracts it — otherwise dividing a cumulative counter
by the interval would report a rate that only ever climbs. Forwarding
flows are installed with an IPv4 match (one entry per `src -> dst` pair)
so these stats actually carry the IP addresses the detector keys on.

That list of tuples is the single "window" everything downstream
consumes. The poll interval is the most important knob in the whole
system: a short window reacts faster but costs more CPU, and a window
wider than the attack (e.g. 30 s against a 20 s burst) can miss the
attack entirely. The experiments sweep 30 / 10 / 5 / 2 s precisely to
measure that trade-off.

---

## 4. Module 2 — the rule layer (`controller/detector.py`)

This is stage 1. It is deliberately simple arithmetic so it can run on
every poll. `RuleLayer.evaluate(flows)` computes four signals over the
window and fires if any crosses its threshold:

- **Per-destination packet rate** (`dst_pps`) — a single victim host
  being flooded (classic volumetric / SYN flood).
- **Per-/24 packet rate** (`subnet_pps`) — the whole victim subnet being
  flooded even if no single host looks hot. This is what catches carpet
  bombing, where each individual address stays under the per-host limit.
- **Source-IP entropy** — Shannon entropy of the source addresses,
  normalised to 0..1. A spike toward 1 means traffic from a huge number
  of different (often spoofed) sources.
- **Destination-IP entropy** — a drop toward 0 means almost everything is
  aimed at one address, another volumetric signature.

Entropy is normalised by dividing by `log2(n)` so the same thresholds
work whether the window has ten flows or ten thousand. When any signal
fires, `evaluate` returns the target (host or `/24`) and the list of
reasons; an empty dict means "all clear".

### Auto-calibration instead of magic numbers

Hard-coded packet-rate thresholds only work on the one link speed they
were tuned for. Instead the rule layer calibrates itself to the traffic
it actually sees:

- `observe_baseline(flows)` records the peak benign per-host and per-/24
  rates during a warm-up period.
- `finalize_calibration(factor=3.0)` sets each threshold to `factor ×`
  that benign peak, with a floor so a tiny sample can't produce an absurd
  threshold.

So the threshold becomes "three times the busiest thing we saw while the
network was healthy." This is what fixed the false-positive problem in
the first experiment run: before calibration, a normal flash crowd could
cross a fixed threshold; after, the threshold sits safely above benign
peaks, so the reported false-positive rate is 0.

---

## 5. Module 3 — ML confirmation (`ml/`)

Stage 2 only runs after the rule layer has already raised an alert, so
the expensive model touches very little traffic.

- `ml/features.py` turns the flow window into a fixed 22-feature vector
  (rates, entropies, flow/packet counts, and so on) via
  `flow_to_features`. The feature list is `FEATURE_NAMES`.
- `ml/train.py` trains a hybrid Random Forest + XGBoost classifier
  (soft-voting) on labelled windows and writes `ml/model.joblib`.
- At runtime `_ml_says_attack` builds the features for the alerting
  window and calls `model.predict`. `1` means attack, `0` means benign.

The model is optional. If `EG_MODEL` points at nothing,
`EG_DETECTOR=rules` is selected, or joblib isn't installed, the
controller logs a warning and runs on the rule layer alone — the whole
thing still functions, just without the second opinion. The three
`EG_DETECTOR` modes (`rules`, `ml`, `hybrid`) are what the experiments
compare.

---

## 6. Module 4 — two-stage mitigation

This is the "brake first, decide second" logic, all in `stats_reply`:

1. **Brake.** As soon as the rule layer alerts (and the mode isn't
   `rules`-only), `_apply_meter` installs an OpenFlow *meter* on the
   target — a rate limit that slows the suspicious traffic without
   cutting it off. The victim keeps getting service; the flood is capped.
2. **Decide.** The ML model classifies the same window.
3. **Commit or release.**
   - Attack → `_drop` installs a high-priority drop rule on the target
     with an `idle_timeout`, so it clears itself automatically once the
     traffic stops. The mitigation latency (alert → drop) is recorded.
   - Benign (flash crowd) → `_release_meter` deletes the rate limit and
     traffic returns to normal. A legitimate spike is never left blocked.

`_target_match` builds the OpenFlow match for either a single host or a
whole `/24`, so the same mitigation path handles both a focused flood and
a carpet-bombing spread. `_expire_mitigations` reaps drop rules whose
timeout has passed.

> **Known limitation (honest note).** The current drop acts on the
> victim *destination*, so while a drop is active, legitimate traffic to
> that same victim is dropped too. That is why service-availability /
> throughput during mitigation is **not** reported as a trustworthy
> result — it is a real design issue, documented rather than hidden.

---

## 7. Module 5 — ARP guard + BCP38 (`controller/arp_guard.py`)

This defends against spoofing and runs on `packet-in`, independent of the
DDoS pipeline. It keeps a trusted binding table — `ip → (mac, dpid,
port)` — that works like Dynamic ARP Inspection, but in the controller:

- `check_arp` — every ARP packet is matched against the table. If an IP
  is claimed with the wrong MAC, or from the wrong switch/port, the
  packet is dropped and the source port flagged. An attacker on port 3
  claiming to be the gateway (which the table says lives on port 1) is
  rejected before any host is poisoned.
- `check_ip_source` — a BCP38-style check on ordinary IP packets: the
  source address must belong to the port it arrived on, so a host can't
  forge a source IP for an amplification attack.

In the lab the table is seeded from the known hosts (trust-on-first-use
before attacks begin); in a real network it would come from DHCP
snooping. Every rejected packet is appended to `violations`, which is
what the experiment counts (18/18 blocked with the guard on, 0 with it
off).

---

## 8. The live dashboard

The controller runs a small WSGI app (`EdgeGuardREST`) on Ryu's port
8080:

- `GET /edgeguard/state` returns live JSON — current config, counters
  (windows, alerts, mitigations, releases), the last window, calibration
  result, and a rolling event log.
- `GET /` serves `dashboard/index.html`, which polls that endpoint every
  two seconds and renders real controller events (it falls back to bundled
  sample data only when no controller is reachable, with a visible
  banner). It is wired to the controller, not a mockup of someone else's
  tool.

The same JSON API is also how the experiment harness measures the system
— it reads ground truth from the controller's own counters rather than
guessing from the outside.

---

## 9. The experiment harness — `experiments/run.py`

This is what produces the measured numbers. Each case runs three timed
phases so every metric has a ground truth to compare against:

| Phase | Duration | What's running | What it measures |
|-------|----------|----------------|------------------|
| Baseline | 16 s (12 s warm-up) | normal traffic only | calibrates thresholds; baseline false positives |
| Flash crowd | 16 s | a legitimate traffic spike | false positives on a benign spike |
| Attack | 30 s | the attack + background traffic | detection and mitigation |

The harness sweeps the full matrix — attack type (SYN burst / carpet /
ARP poison) × poll interval (30/10/5/2 s) × detector (rules/ml/hybrid),
plus ARP on/off — repeats each case (default 3) and averages with
`aggregate()`. Metrics (`detection_rate`, `detection_latency_s`,
`mitigation_latency_s`, false-positive rates, controller CPU) are read
from `/edgeguard/state` and written to a results CSV.

`experiments/simulate.py` is a separate, clearly-labelled *logic-level*
simulation of the detector on synthetic windows — useful for sanity
checks without a full Mininet/OVS stack, but not the live benchmark.
`experiments/plot.py` and `make_sample.py` build the charts and the
bundled demo data.

---

## 10. What the measured results show

From the VM runs (hybrid detector, averaged over three repeats):

- **ARP guard** — 18/18 spoofed packets blocked with the guard on, 0
  blocked with it off. The spoofing defense works exactly as designed.
- **Detection by poll interval** — at a 30 s window the short attacks are
  missed; at 10 s or faster both SYN flood and carpet bombing are caught
  (carpet drops slightly at the 2 s window because each window holds less
  of the spread). The take-away: the poll interval must be ≤ 10 s.
- **False positives** — 0 on both normal traffic and the flash crowd,
  thanks to the auto-calibrated thresholds.
- **Controller CPU** — ~12–18 % under SYN flood, ~34–45 % under carpet
  bombing (heavier because it touches many more flows). The controller is
  not the bottleneck at this scale.

Throughput and end-to-end service availability during mitigation are
deliberately left out of the trustworthy results for the drop-scope
reason in §6 — the honest reportable set is the four items above.

---

## 11. File map

| Path | Role |
|------|------|
| `topology/edge_guard_topo.py` | Mininet data plane (users, bots, victim /24) |
| `controller/edge_guard.py` | Ryu app: stats poll, pipeline, mitigation, dashboard API |
| `controller/detector.py` | Stage-1 rule layer: rates, entropy, auto-calibration |
| `controller/arp_guard.py` | Module 5: ARP inspection + BCP38 source check |
| `ml/features.py`, `ml/train.py` | Stage-2 feature extraction and model training |
| `traffic/attacks.py`, `traffic/legit.py` | Attack and legitimate-traffic generators (lab-scoped) |
| `experiments/run.py` | Full benchmark matrix, reads metrics from the controller |
| `experiments/simulate.py` | Logic-level detector simulation (synthetic) |
| `dashboard/index.html` | Live monitor polling `/edgeguard/state` |

See [SETUP.md](SETUP.md) to run it end to end.
