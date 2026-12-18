#!/usr/bin/env python3
"""Plot the experiment results.

    python3 experiments/plot.py --data data/results.csv --outdir data/plots

Produces: detection latency vs polling interval (per detector), and
false-positive rate during the flash crowd per detector. Uses only
matplotlib so it runs anywhere.
"""
import argparse
import csv
import os
from collections import defaultdict


def load(path):
    with open(path) as fh:
        return list(csv.DictReader(fh))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/results.csv")
    ap.add_argument("--outdir", default="data/plots")
    a = ap.parse_args()
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = load(a.data)
    os.makedirs(a.outdir, exist_ok=True)

    # detection latency vs polling interval, one line per detector
    series = defaultdict(lambda: defaultdict(list))
    for r in rows:
        series[r["detector"]][float(r["poll_s"])].append(float(r["detection_latency_s"]))
    plt.figure(figsize=(7, 4.5))
    for det, bypoll in series.items():
        xs = sorted(bypoll)
        ys = [sum(bypoll[x]) / len(bypoll[x]) for x in xs]
        plt.plot(xs, ys, marker="o", label=det)
    plt.gca().invert_xaxis()
    plt.xlabel("Polling interval (s)"); plt.ylabel("Mean detection latency (s)")
    plt.title("Detection latency vs polling interval")
    plt.legend(); plt.grid(True, alpha=0.3); plt.tight_layout()
    plt.savefig(os.path.join(a.outdir, "latency_vs_poll.png"), dpi=150)

    # FPR during flash crowd per detector
    fpr = defaultdict(list)
    for r in rows:
        fpr[r["detector"]].append(float(r["fpr_flashcrowd"]))
    plt.figure(figsize=(6, 4))
    dets = sorted(fpr)
    plt.bar(dets, [sum(fpr[d]) / len(fpr[d]) for d in dets])
    plt.ylabel("Mean FPR during flash crowd")
    plt.title("False positives on legitimate spikes")
    plt.tight_layout()
    plt.savefig(os.path.join(a.outdir, "fpr_flashcrowd.png"), dpi=150)
    print("plots ->", a.outdir)


if __name__ == "__main__":
    main()
