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

### Architecture

The data plane (a Mininet network of users, attackers, and victim
servers) is forwarded by Open vSwitch. The controller watches it over
two channels — flow statistics and ARP/packet-in — and pushes back
meter, drop, and ARP-block rules.

```mermaid
flowchart TB
    subgraph DP["Data plane: Mininet / Open vSwitch"]
        direction LR
        U["Users +<br/>flash crowd"]
        A["Attackers"]
        E["OVS edge"]
        K["OVS core"]
        V["Victim /24<br/>servers"]
        U --> E
        A --> E
        E --> K --> V
    end
    subgraph CP["Ryu controller: SDN Edge Guard"]
        direction LR
        M1["1 . Flow-stats collector"]
        M2["2 . Rule layer<br/>rate + entropy"]
        M3["3 . ML confirm<br/>RF / XGBoost"]
        M4["4 . Mitigation<br/>meter then drop"]
        M5["5 . ARP guard<br/>IP-MAC-port + BCP38"]
        M1 --> M2 --> M3 --> M4
    end
    E -. "flow stats + ARP packet-in" .-> M1
    E -. "ARP packet-in" .-> M5
    M4 -. "meter / drop rules" .-> E
    M5 -. "drop spoofed ARP / IP" .-> E
```

### Two-stage detection and mitigation

The rule layer reacts in one polling interval by applying a temporary
rate limit (the "brake"), then the ML model confirms before anything is
dropped — so a legitimate flash crowd gets the meter released instead of
being blocked.

```mermaid
flowchart LR
    S["Collect flow stats<br/>every N seconds"] --> R{"Rate or entropy<br/>over threshold?"}
    R -- no --> S
    R -- yes --> M["Apply temporary<br/>rate-limit (meter)"]
    M --> ML{"ML confirm:<br/>attack?"}
    ML -- yes --> D["Drop at ingress<br/>(timed rule)"]
    ML -- "no: flash crowd" --> REL["Release meter"]
    D --> W["Watch; remove rule<br/>when attack stops"]
    REL --> S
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
| `dashboard/index.html` | Live monitor page served by the controller at `:8080` |
| `data/sample/` | A small sample flow-feature CSV and a trained demo model |

## Live dashboard

The controller serves a monitoring page on its WSGI port. Once
`ryu-manager` is running, open **http://localhost:8080/** — it polls
`/edgeguard/state` every 2 s and shows real events: alerts and why they
fired, meters applied, drops with their detection latency, ML releases
on a flash crowd, ARP blocks, and the active mitigations. When an attack
is launched the counters and event log update live.

![Edge Guard dashboard](docs/dashboard.png)

*(Shown here with the controller offline, so the page is displaying its
clearly-labelled sample data. With the controller running, the banner
disappears and every row is a real controller event.)*

## How it works

See [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) for a module-by-module
walkthrough of the code — how a packet becomes an alert, the two-stage
brake-then-decide mitigation, the ARP guard, and how the experiment
harness produces the measured numbers.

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
