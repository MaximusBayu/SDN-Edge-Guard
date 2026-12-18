#!/usr/bin/env python3
"""Scenario-matrix experiment runner.

Drives the three test scenarios across the variables in the proposal
(polling interval, detector type, ARP guard on/off) and records the
metrics to a CSV. It orchestrates traffic by issuing commands to the
Mininet hosts; the controller must already be running with the matching
EG_* environment variables.

This is a scaffold: it wires up the matrix, timing, and CSV logging.
The host-command hooks (`run_on`) are where you plug in your Mininet
API objects — see docs/SETUP.md. Without a live net it prints the plan.

    sudo python3 experiments/run.py --net            # with a live Mininet
    python3 experiments/run.py --dry-run             # just print the matrix
"""
import argparse
import csv
import itertools
import time

SCENARIOS = ["syn_burst", "carpet", "arp_poison"]
POLLS = [30, 10, 5, 2]
DETECTORS = ["rules", "ml", "hybrid"]
ARP = [True, False]

FIELDS = ["scenario", "poll_s", "detector", "arp_guard",
          "detection_latency_s", "mitigation_latency_s",
          "precision", "recall", "fpr", "fpr_flashcrowd",
          "legit_throughput_pct", "controller_cpu_pct"]


def matrix():
    for scen, poll, det, arp in itertools.product(SCENARIOS, POLLS, DETECTORS, ARP):
        # ARP guard only varies for the arp_poison scenario; keep it on elsewhere.
        if scen != "arp_poison" and arp is False:
            continue
        yield scen, poll, det, arp


def run_case(net, scen, poll, det, arp):
    """Execute one case and return a metrics dict.

    With --net this should: (re)start the controller with EG_POLL/
    EG_DETECTOR/EG_ARP set, start the flashcrowd + baseline traffic,
    launch the attack, watch the controller log for the first alert and
    the mitigation, then compute metrics from the logs. Left as a hook
    so the lab's own Mininet objects can be passed in.
    """
    if net is None:
        print("  [dry-run] %-10s poll=%2ds det=%-6s arp=%s"
              % (scen, poll, det, arp))
        return None
    raise NotImplementedError(
        "wire run_case() to your Mininet net; see docs/SETUP.md")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", action="store_true", help="run against a live Mininet")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--out", default="data/results.csv")
    a = ap.parse_args()

    net = None
    if a.net:
        from topology.edge_guard_topo import build
        net = build()

    rows = []
    for scen, poll, det, arp in matrix():
        res = run_case(net, scen, poll, det, arp)
        if res:
            res.update(scenario=scen, poll_s=poll, detector=det, arp_guard=arp)
            rows.append(res)
        time.sleep(0.05)

    if rows:
        with open(a.out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows)
        print("wrote", len(rows), "rows ->", a.out)
    if net is not None:
        net.stop()


if __name__ == "__main__":
    main()
