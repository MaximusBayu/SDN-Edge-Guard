# SDN Edge Guard

Automatic detection and mitigation of DDoS and spoofing attacks using
Software-Defined Networking (Ryu + Open vSwitch + Mininet).

This is the lab for the *Keamanan Jaringan Lanjut* group project
(topic: Network attack and defense). It builds a simulated ISP edge in
Mininet, runs attacks against it, and defends it automatically from a
Ryu controller.

> **Isolated lab only.** Everything runs inside Mininet on a single VM
> with no route to the internet. The attack scripts here are for
> testing this defense against its own simulated hosts. Do not point
> them at any machine, resolver, or network you do not own.

## What it does

A Ryu application watches traffic statistics from the switches and
defends the victim subnet in two stages:

1. **Rule layer (fast).** Per-destination and per-/24 packet-rate
   thresholds plus source/destination IP entropy raise an early alert
   and install a temporary *meter* (rate limit) within seconds.
2. **ML confirmation.** A Random Forest / XGBoost model classifies the
   flow window. If it is an attack the traffic is dropped at the
   ingress switch; if it is a legitimate spike (flash crowd) the meter
   is released.

A fifth module, the **ARP guard**, validates every ARP packet against
an IP–MAC–port binding table (like Dynamic ARP Inspection) and applies
BCP38-style source-address checks.

```
        ┌─────────────────────── Ryu controller ───────────────────────┐
        │ 1 flow-stats → 2 rule layer → 3 ML confirm → 4 mitigation     │
        │                      5 ARP guard                              │
        └───────────────▲───────────────────────────┬──────────────────┘
          flow stats / ARP packet-in        meter / drop rules
        ┌───────────────┴───────────────────────────▼──────────────────┐
   users + ──► [ OVS edge ] ──────────────► [ OVS core ] ──► victim /24
   attackers                                                 servers
```

## Layout

| Path | What it is |
|------|------------|
| `topology/edge_guard_topo.py` | Mininet topology (edge + core switch, users, attackers, victim /24) |
| `controller/edge_guard.py` | Ryu app: stats, rule layer, mitigation, orchestration |
| `controller/arp_guard.py` | ARP + source-address validation module |
| `controller/detector.py` | Rule-layer thresholds and Shannon entropy |
| `ml/features.py` | Flow-window feature extraction (22 features, after Mahar et al.) |
| `ml/train.py` | Train and save the RF / XGBoost model |
| `traffic/attacks.py` | SYN-flood bursts, carpet bombing /24, ARP poisoning (lab only) |
| `traffic/legit.py` | Background benign traffic and flash crowd |
| `experiments/run.py` | Runs the scenario matrix, logs metrics to CSV |
| `experiments/plot.py` | Plots detection latency, FPR, throughput |
| `data/sample/` | A small sample flow-feature CSV and a trained demo model |

## Quick start

See [`docs/SETUP.md`](docs/SETUP.md) for the full VM setup. In short:

```bash
# 1. terminal A — start the controller
ryu-manager controller/edge_guard.py

# 2. terminal B — start the lab network
sudo python3 topology/edge_guard_topo.py

# 3. inside the Mininet CLI — generate traffic + attacks
mininet> source experiments/demo.mn
```

To try the ML part without Mininet, train on the sample data:

```bash
python3 ml/train.py --data data/sample/flows_sample.csv --out ml/model.joblib
```

## Test scenarios

| Scenario | What it exercises |
|----------|-------------------|
| SYN flood in short bursts (pulse-wave) | detection latency vs polling interval |
| Carpet bombing across a /24 | per-/24 aggregation and entropy |
| ARP poisoning | the ARP guard |

A legitimate **flash crowd** runs in the background of every scenario
so false positives can be measured.

## Metrics

Detection latency, time-to-mitigate, precision / recall / FPR, FPR
during the flash crowd, legitimate throughput preserved, and controller
CPU. Baseline: Mahar et al. (2026), 30 s polling, RF + XGBoost.

## License

MIT — see [`LICENSE`](LICENSE). For education and defensive research.
