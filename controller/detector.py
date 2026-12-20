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

    Thresholds are per-instance so the controller can override them from
    the environment, and `observe_baseline` / `finalize_calibration`
    let it auto-tune the packet-rate thresholds to the benign traffic it
    actually sees (so the same rules work across different link speeds and
    testbeds instead of using hard-coded numbers).
    """

    def __init__(self, dst_pps=DST_PPS_THRESHOLD, subnet_pps=SUBNET_PPS_THRESHOLD,
                 src_entropy=SRC_ENTROPY_SPIKE, dst_entropy=DST_ENTROPY_DROP):
        self.dst_pps_threshold = float(dst_pps)
        self.subnet_pps_threshold = float(subnet_pps)
        self.src_entropy_spike = float(src_entropy)
        self.dst_entropy_drop = float(dst_entropy)
        self._base_dst_max = 0.0
        self._base_subnet_max = 0.0

    # ---- window measurement ------------------------------------------
    @staticmethod
    def _window(flows):
        dst_pps = defaultdict(float)
        subnet_pps = defaultdict(float)
        src_counts = defaultdict(int)
        dst_counts = defaultdict(int)
        for src, dst, pkts, iv in flows:
            iv = iv or 1.0
            dst_pps[dst] += pkts / iv
            subnet_pps[subnet24(dst)] += pkts / iv
            src_counts[src] += pkts
            dst_counts[dst] += pkts
        return dst_pps, subnet_pps, src_counts, dst_counts

    # ---- auto-calibration on benign traffic --------------------------
    def observe_baseline(self, flows):
        """Record the peak benign rates seen, for threshold calibration."""
        dst_pps, subnet_pps, _, _ = self._window(flows)
        self._base_dst_max = max(self._base_dst_max, max(dst_pps.values(), default=0.0))
        self._base_subnet_max = max(self._base_subnet_max,
                                    max(subnet_pps.values(), default=0.0))

    def finalize_calibration(self, factor=3.0, floor_dst=400.0, floor_subnet=800.0):
        """Set packet-rate thresholds to `factor` x the benign peak.

        A floor keeps the thresholds sane when the benign sample is tiny.
        Entropy thresholds are left as configured. Returns the new values.
        """
        self.dst_pps_threshold = max(floor_dst, self._base_dst_max * factor)
        self.subnet_pps_threshold = max(floor_subnet, self._base_subnet_max * factor)
        return {"dst_pps": round(self.dst_pps_threshold, 1),
                "subnet_pps": round(self.subnet_pps_threshold, 1),
                "benign_dst_max": round(self._base_dst_max, 1),
                "benign_subnet_max": round(self._base_subnet_max, 1)}

    # ---- detection ---------------------------------------------------
    def evaluate(self, flows):
        dst_pps, subnet_pps, src_counts, dst_counts = self._window(flows)
        src_h = shannon_entropy(src_counts)
        dst_h = shannon_entropy(dst_counts)

        hot_dst = max(dst_pps.items(), key=lambda kv: kv[1], default=(None, 0))
        hot_net = max(subnet_pps.items(), key=lambda kv: kv[1], default=(None, 0))

        reasons = []
        target = None
        if hot_dst[1] >= self.dst_pps_threshold:
            reasons.append("dst_pps")
            target = hot_dst[0]
        if hot_net[1] >= self.subnet_pps_threshold:
            reasons.append("subnet_pps")
            target = target or hot_net[0]
        if src_h >= self.src_entropy_spike:
            reasons.append("src_entropy_high")
            target = target or hot_net[0]        # carpet: many srcs, spread dsts
        if dst_h <= self.dst_entropy_drop and dst_counts:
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
