#!/usr/bin/env python3
"""Logic-level simulation of the Edge Guard detection pipeline.

   >>> THIS IS NOT THE MININET BENCHMARK <<<
It runs the REAL detection code — controller/detector.py (RuleLayer),
ml/features.py, and the trained model — over SYNTHETIC per-window flow
data for each scenario, and reports what the detection logic does:
detection rate, false-positive rate (rules-only vs hybrid), and the
number of polling windows to first detection.

What it does NOT measure (these need a live Mininet/OVS/Ryu VM):
  * true wall-clock detection and mitigation latency in seconds
  * legitimate throughput preserved during an attack
  * controller CPU, and real OpenFlow meter behavior

Synthetic traffic here is deliberately close to separable, so detection
and precision look high; that is a property of the stand-in data, not a
performance claim. Treat the output as a logic check, not a result to
report as measured network performance.

    python3 experiments/simulate.py --out data/sim_results.csv
"""
import argparse
import csv
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "controller"))

from detector import RuleLayer
from ml.features import flow_to_features

import joblib

VICTIMS = ["10.0.0.%d" % i for i in range(1, 5)]
USERS = ["10.0.1.%d" % i for i in range(1, 60)]
BOTS = ["10.0.2.%d" % i for i in range(1, 255)]

POLLS = [30, 10, 5, 2]
DETECTORS = ["rules", "hybrid"]
WINDOWS = 40            # windows simulated per run
ATTACK_START = 10       # attack begins at this window
REPEATS = 5             # repeats per config, for averaging


# ---- per-window synthetic traffic (one window = one poll interval) ----
def w_benign():
    return [(random.choice(USERS), random.choice(VICTIMS), random.randint(5, 60), 1)
            for _ in range(random.randint(8, 40))]


def w_flashcrowd():
    dst = random.choice(VICTIMS)
    return [(random.choice(USERS), dst, random.randint(10, 40), 1)
            for _ in range(random.randint(80, 160))]


def w_syn_burst(active):
    if not active:                      # pulse-wave: off between bursts
        return w_benign()
    dst = random.choice(VICTIMS)
    return [("10.0.0.%d" % random.randint(2, 254), dst, 1, 1)
            for _ in range(random.randint(200, 600))]


def w_carpet():
    return [(random.choice(BOTS), random.choice(VICTIMS), random.randint(1, 3), 1)
            for _ in range(random.randint(300, 800))]


def scenario_windows(name):
    """Yield (window_flows, is_attack) for one run of a scenario.

    A background flash crowd is injected around the middle of every run,
    so false positives on legitimate spikes are always exercised.
    """
    flash_at = ATTACK_START + 6
    for i in range(WINDOWS):
        attack = i >= ATTACK_START
        if i == flash_at:                       # legitimate spike (label 0)
            yield w_flashcrowd(), False
            continue
        if not attack:
            yield w_benign(), False
            continue
        if name == "syn_burst":
            # pulse-wave: 3 windows on, 2 off
            on = ((i - ATTACK_START) % 5) < 3
            yield w_syn_burst(on), on
        elif name == "carpet":
            yield w_carpet(), True
        else:
            yield w_benign(), False


def run_case(model, scenario, detector):
    rules = RuleLayer()
    tp = fp = tn = fn = 0
    first_detect = None
    for i, (flows, is_attack) in enumerate(scenario_windows(scenario)):
        alert = rules.evaluate(flows)
        fired = bool(alert)
        if fired and detector == "hybrid" and model is not None:
            feats = flow_to_features(flows, alert)
            fired = int(model.predict([feats])[0]) == 1
        if is_attack:
            if fired:
                tp += 1
                if first_detect is None and i >= ATTACK_START:
                    first_detect = i - ATTACK_START
            else:
                fn += 1
        else:
            if fired:
                fp += 1
            else:
                tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "detection_rate": recall,
        "precision": precision,
        "fpr": fpr,
        "windows_to_detect": first_detect if first_detect is not None else -1,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="data/sample/model_demo.joblib")
    ap.add_argument("--out", default="data/sim_results.csv")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    random.seed(a.seed)

    model = joblib.load(a.model) if os.path.exists(a.model) else None
    if model is None:
        print("warning: no model at %s; hybrid == rules" % a.model)

    rows = []
    for scenario in ["syn_burst", "carpet"]:
        for poll in POLLS:
            for det in DETECTORS:
                agg = {"detection_rate": [], "precision": [], "fpr": [], "wtd": []}
                for _ in range(REPEATS):
                    r = run_case(model, scenario, det)
                    agg["detection_rate"].append(r["detection_rate"])
                    agg["precision"].append(r["precision"])
                    agg["fpr"].append(r["fpr"])
                    if r["windows_to_detect"] >= 0:
                        agg["wtd"].append(r["windows_to_detect"])
                mean = lambda xs: sum(xs) / len(xs) if xs else 0.0
                wtd = mean(agg["wtd"])
                rows.append({
                    "scenario": scenario, "poll_s": poll, "detector": det,
                    "detection_rate": round(mean(agg["detection_rate"]), 3),
                    "precision": round(mean(agg["precision"]), 3),
                    "fpr": round(mean(agg["fpr"]), 3),
                    "windows_to_detect": round(wtd, 2),
                    # modeled only: one polling window of delay, in seconds.
                    "modeled_latency_s": round((wtd + 0.5) * poll, 2),
                })

    with open(a.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote", len(rows), "rows ->", a.out)
    # quick console summary of the one informative contrast
    print("\nFPR on the flash-crowd window, rules-only vs hybrid:")
    for scen in ["syn_burst", "carpet"]:
        r = [x for x in rows if x["scenario"] == scen and x["poll_s"] == 5]
        d = {x["detector"]: x["fpr"] for x in r}
        print("  %-10s rules=%.3f  hybrid=%.3f" % (scen, d["rules"], d["hybrid"]))


if __name__ == "__main__":
    main()
