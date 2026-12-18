"""Rule layer: packet-rate thresholds and Shannon entropy.

This is stage 1 of the two-stage pipeline. It is intentionally cheap so
it can run on every stats poll and raise an alert within one interval.
The ML model (stage 2) confirms before anything is dropped.
"""
import math
from collections import defaultdict

# Defaults; tune per link speed. Rates are packets/second.
DST_PPS_THRESHOLD = 2000       # one destination host
SUBNET_PPS_THRESHOLD = 6000    # one /24 (catches carpet bombing)
SRC_ENTROPY_SPIKE = 0.85       # normalized 0..1; high = many spoofed srcs
DST_ENTROPY_DROP = 0.35        # normalized 0..1; low = traffic to one victim


def shannon_entropy(counts):
    """Normalized Shannon entropy (0..1) of a dict of counts."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c <= 0:
            continue
        p = c / total
        h -= p * math.log2(p)
    n = len(counts)
    if n <= 1:
        return 0.0
    return h / math.log2(n)   # divide by max entropy log2(n)


def subnet24(ip):
    a, b, c, _ = ip.split(".")
    return "%s.%s.%s.0/24" % (a, b, c)


class RuleLayer:
    """Evaluates one window of per-flow packet counts.

    `flows` is an iterable of (src_ip, dst_ip, pkts, interval_s).
    Returns a dict describing the alert (empty if nothing fired).
    """

    def evaluate(self, flows):
        dst_pps = defaultdict(float)
        subnet_pps = defaultdict(float)
        src_counts = defaultdict(int)
        dst_counts = defaultdict(int)
        interval = 1.0

        for src, dst, pkts, iv in flows:
            interval = iv or 1.0
            dst_pps[dst] += pkts / interval
            subnet_pps[subnet24(dst)] += pkts / interval
            src_counts[src] += pkts
            dst_counts[dst] += pkts

        src_h = shannon_entropy(src_counts)
        dst_h = shannon_entropy(dst_counts)

        hot_dst = max(dst_pps.items(), key=lambda kv: kv[1], default=(None, 0))
        hot_net = max(subnet_pps.items(), key=lambda kv: kv[1], default=(None, 0))

        reasons = []
        target = None
        if hot_dst[1] >= DST_PPS_THRESHOLD:
            reasons.append("dst_pps")
            target = hot_dst[0]
        if hot_net[1] >= SUBNET_PPS_THRESHOLD:
            reasons.append("subnet_pps")
            target = target or hot_net[0]
        if src_h >= SRC_ENTROPY_SPIKE:
            reasons.append("src_entropy_high")
        if dst_h <= DST_ENTROPY_DROP and dst_counts:
            reasons.append("dst_entropy_low")
            target = target or hot_dst[0]

        if not reasons:
            return {}
        return {
            "target": target,
            "reasons": reasons,
            "src_entropy": round(src_h, 3),
            "dst_entropy": round(dst_h, 3),
            "hot_dst_pps": round(hot_dst[1], 1),
            "hot_subnet_pps": round(hot_net[1], 1),
        }
