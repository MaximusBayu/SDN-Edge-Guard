# Lab setup

Everything runs in **one isolated VM** with no internet route. Tested on
Ubuntu 22.04.

## 1. Install

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch python3-pip hping3
# Ryu (use a venv; Ryu pins older deps)
python3 -m venv ~/ryu-venv && source ~/ryu-venv/bin/activate
pip install ryu eventlet==0.30.2
# ML + traffic tooling for this repo
pip install -r requirements.txt
```

Check Open vSwitch supports OpenFlow 1.3 meters (the rate-limit
mitigation depends on it):

```bash
sudo ovs-vsctl show
sudo ovs-ofctl -O OpenFlow13 dump-meters s1   # after the topo is up
```

If meters are unsupported on your build, the controller logs a warning
and falls back to drop-only mitigation (see the risk table in the
proposal).

## 2. Run the demo

```bash
# terminal A
source ~/ryu-venv/bin/activate
EG_POLL=5 EG_DETECTOR=hybrid EG_ARP=1 ryu-manager controller/edge_guard.py

# terminal B
sudo python3 topology/edge_guard_topo.py
mininet> source experiments/demo.mn
```

Open the live dashboard at **http://localhost:8080/** while the demo
runs — the counters and event log update as the attack hits and the
defense reacts.

Watch terminal A for `rule alert:` then `MITIGATED`. Try the ARP guard:

```bash
mininet> bot1 python3 traffic/attacks.py arp 10.0.0.1 10.0.0.2
```

The controller log shows the ARP packets being dropped by the guard.

## 3. Train / retrain the model

Ships with a demo model trained on synthetic data. To regenerate:

```bash
python3 experiments/make_sample.py --rows 2000 --out data/sample/flows_sample.csv
python3 ml/train.py --data data/sample/flows_sample.csv --out ml/model.joblib
```

For the real project, replace the synthetic sample with features
extracted from your own lab captures and from CIC-DDoS2019 /
CICIoT2023.

## 4. Run the experiment matrix

```bash
python3 experiments/run.py --dry-run          # print the plan
sudo python3 experiments/run.py --net          # run it (wire run_case first)
python3 experiments/plot.py --data data/results.csv
```

`run_case()` in `experiments/run.py` is the one hook to finish: start
traffic on the Mininet hosts, read the controller log for the alert and
mitigation timestamps, and compute the metrics. It is left open so it
can use your Mininet `net` objects directly.

## Environment variables

| Var | Default | Meaning |
|-----|---------|---------|
| `EG_POLL` | 5 | stats poll interval (s) |
| `EG_DETECTOR` | hybrid | `rules` \| `ml` \| `hybrid` |
| `EG_ARP` | 1 | enable ARP guard |
| `EG_MODEL` | ml/model.joblib | classifier path |

## Safety

The attack scripts refuse any target outside `10.0.0.0/24` and
`10.0.2.0/24`. Keep the VM off bridged networking. These tools are for
testing this defense in the lab, nothing else.
