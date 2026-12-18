"""Flow-window feature extraction.

Turns one polling window of (src, dst, pkts, interval) flows plus the
rule-layer alert into a fixed feature vector for the classifier. The
feature set mirrors the flow statistics used by Mahar et al. (2026):
packet-rate aggregates, flow spread, and entropy.

FEATURE_NAMES is the canonical order; ml/train.py reads the same names
from the CSV so training and inference stay aligned.
"""
import os
import sys
from collections import defaultdict
from statistics import pstdev, mean

# Make the import work whether this file is imported as ml.features, run
# from the repo root, or imported from inside ml/ or controller/.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_ROOT, os.path.join(_ROOT, "controller")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from detector import shannon_entropy, subnet24

FEATURE_NAMES = [
    "n_flows", "n_src", "n_dst", "n_subnet",
    "total_pps", "max_dst_pps", "mean_dst_pps", "std_dst_pps",
    "max_subnet_pps", "src_entropy", "dst_entropy",
    "pkts_per_flow_mean", "pkts_per_flow_std",
    "dst_per_src_mean", "src_per_dst_mean",
    "hot_dst_share", "hot_subnet_share",
    "flows_per_src_mean", "flows_per_dst_mean",
    "single_pkt_flow_ratio", "top1_dst_pps", "top1_src_pps",
]


def flow_to_features(flows, alert=None):
    interval = 1.0
    dst_pps = defaultdict(float)
    subnet_pps = defaultdict(float)
    src_counts = defaultdict(int)
    dst_counts = defaultdict(int)
    src_pps = defaultdict(float)
    flows_per_src = defaultdict(int)
    flows_per_dst = defaultdict(int)
    dst_per_src = defaultdict(set)
    src_per_dst = defaultdict(set)
    pkts_list = []
    single = 0

    for src, dst, pkts, iv in flows:
        interval = iv or 1.0
        dst_pps[dst] += pkts / interval
        src_pps[src] += pkts / interval
        subnet_pps[subnet24(dst)] += pkts / interval
        src_counts[src] += pkts
        dst_counts[dst] += pkts
        flows_per_src[src] += 1
        flows_per_dst[dst] += 1
        dst_per_src[src].add(dst)
        src_per_dst[dst].add(src)
        pkts_list.append(pkts)
        if pkts <= 1:
            single += 1

    total_pps = sum(dst_pps.values()) or 1.0
    dvals = list(dst_pps.values()) or [0.0]
    svals = list(src_pps.values()) or [0.0]
    f = {
        "n_flows": len(flows),
        "n_src": len(src_counts),
        "n_dst": len(dst_counts),
        "n_subnet": len(subnet_pps),
        "total_pps": total_pps,
        "max_dst_pps": max(dvals),
        "mean_dst_pps": mean(dvals),
        "std_dst_pps": pstdev(dvals) if len(dvals) > 1 else 0.0,
        "max_subnet_pps": max(subnet_pps.values(), default=0.0),
        "src_entropy": shannon_entropy(src_counts),
        "dst_entropy": shannon_entropy(dst_counts),
        "pkts_per_flow_mean": mean(pkts_list) if pkts_list else 0.0,
        "pkts_per_flow_std": pstdev(pkts_list) if len(pkts_list) > 1 else 0.0,
        "dst_per_src_mean": mean([len(s) for s in dst_per_src.values()]) if dst_per_src else 0.0,
        "src_per_dst_mean": mean([len(s) for s in src_per_dst.values()]) if src_per_dst else 0.0,
        "hot_dst_share": max(dvals) / total_pps,
        "hot_subnet_share": max(subnet_pps.values(), default=0.0) / total_pps,
        "flows_per_src_mean": mean(list(flows_per_src.values())) if flows_per_src else 0.0,
        "flows_per_dst_mean": mean(list(flows_per_dst.values())) if flows_per_dst else 0.0,
        "single_pkt_flow_ratio": single / len(flows) if flows else 0.0,
        "top1_dst_pps": max(dvals),
        "top1_src_pps": max(svals),
    }
    return [round(float(f[name]), 4) for name in FEATURE_NAMES]
