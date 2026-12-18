#!/usr/bin/env python3
"""Generate a small, synthetic flow-feature sample.

This is NOT a substitute for real captures. It produces labelled
flow-window feature rows so the ML pipeline can be trained and tested
without a running Mininet lab, and so the repo ships with a working
demo model. Replace with real features extracted from your own lab
captures (and from CIC-DDoS2019 / CICIoT2023) for the actual project.

    python3 experiments/make_sample.py --rows 1500 --out data/sample/flows_sample.csv
"""
import argparse
import csv
import random

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ml.features import flow_to_features, FEATURE_NAMES

VICTIMS = ["10.0.0.%d" % i for i in range(1, 5)]
USERS = ["10.0.1.%d" % i for i in range(1, 60)]
BOTS = ["10.0.2.%d" % i for i in range(1, 255)]


def benign_window():
    flows = []
    for _ in range(random.randint(8, 40)):
        src = random.choice(USERS)
        dst = random.choice(VICTIMS)
        flows.append((src, dst, random.randint(5, 60), 5))
    return flows


def syn_burst_window():
    flows = []
    dst = random.choice(VICTIMS)
    for _ in range(random.randint(200, 600)):
        src = "10.0.0.%d" % random.randint(2, 254)   # spoofed
        flows.append((src, dst, 1, 5))               # many single-packet flows
    return flows


def carpet_window():
    flows = []
    for _ in range(random.randint(300, 800)):
        src = random.choice(BOTS)
        dst = random.choice(VICTIMS)                 # spread across /24
        flows.append((src, dst, random.randint(1, 3), 5))
    return flows


def flashcrowd_window():
    flows = []
    dst = random.choice(VICTIMS)
    for _ in range(random.randint(80, 160)):         # many real users, one site
        src = random.choice(USERS)
        flows.append((src, dst, random.randint(10, 40), 5))
    return flows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=1500)
    ap.add_argument("--out", default="data/sample/flows_sample.csv")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    random.seed(a.seed)

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(FEATURE_NAMES + ["label", "kind"])
        for _ in range(a.rows):
            r = random.random()
            if r < 0.45:
                flows, label, kind = benign_window(), 0, "benign"
            elif r < 0.60:
                flows, label, kind = flashcrowd_window(), 0, "flashcrowd"
            elif r < 0.80:
                flows, label, kind = syn_burst_window(), 1, "syn_burst"
            else:
                flows, label, kind = carpet_window(), 1, "carpet"
            w.writerow(flow_to_features(flows) + [label, kind])
    print("wrote", a.rows, "rows ->", a.out)


if __name__ == "__main__":
    main()
