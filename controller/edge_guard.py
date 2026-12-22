"""SDN Edge Guard — Ryu application.

Orchestrates the five modules:
  1. flow-stats collector  (periodic OFPFlowStatsRequest)
  2. rule layer            (controller/detector.py)
  3. ML confirmation       (ml/model.joblib, optional)
  4. mitigation            (meter rate-limit, then drop with timeout)
  5. ARP guard             (controller/arp_guard.py)

Run:  ryu-manager controller/edge_guard.py
Then open the live dashboard at http://localhost:8080/ (JSON at
/edgeguard/state). The dashboard shows real controller events; it is not
a mockup.

Env:
  EG_POLL      stats poll interval in seconds (default 5)
  EG_MODEL     path to joblib model (default ml/model.joblib; optional)
  EG_DETECTOR  rules | ml | hybrid (default hybrid)
  EG_ARP       1 to enable the ARP guard (default 1)

Defensive lab controller; see README.
"""
import os
import sys
import time
import logging
from collections import deque

# Make `from detector ...`, `from arp_guard ...` and `from ml.features ...`
# work no matter what directory ryu-manager is launched from.
_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER,
                                     DEAD_DISPATCHER, set_ev_cls)
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, ether_types, ipv4
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from webob import Response

from detector import RuleLayer, subnet24
from arp_guard import ArpGuard

HERE = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_HTML = os.path.join(HERE, "..", "dashboard", "index.html")

try:
    from ml.features import flow_to_features
    import joblib
except Exception:            # ML is optional; rule layer still works.
    flow_to_features = None
    joblib = None

LOG = logging.getLogger("edge_guard")

POLL = int(os.environ.get("EG_POLL", "5"))
MODEL_PATH = os.environ.get("EG_MODEL", "ml/model.joblib")
MODE = os.environ.get("EG_DETECTOR", "hybrid")
ARP_ON = os.environ.get("EG_ARP", "1") == "1"

# Threshold auto-calibration: for EG_WARMUP seconds after benign traffic
# first appears, learn the benign peak rates and set the packet-rate
# thresholds to EG_CAL_FACTOR x that peak. 0 disables calibration and
# uses the fixed thresholds (optionally overridden by EG_DST_PPS etc).
WARMUP = int(os.environ.get("EG_WARMUP", "0"))
CAL_FACTOR = float(os.environ.get("EG_CAL_FACTOR", "3.0"))


def _rule_kwargs():
    kw = {}
    for env, key in (("EG_DST_PPS", "dst_pps"), ("EG_SUBNET_PPS", "subnet_pps"),
                     ("EG_SRC_ENTROPY", "src_entropy"), ("EG_DST_ENTROPY", "dst_entropy")):
        if os.environ.get(env):
            kw[key] = float(os.environ[env])
    return kw


METER_ID = 1
METER_RATE_KBPS = 2000       # temporary rate limit applied on first alert
DROP_TIMEOUT = 30            # seconds a confirmed-attack drop rule lives

# Lab bindings (would come from DHCP snooping in production).
LAB_BINDINGS = {
    "10.0.0.%d" % i: ("00:00:00:00:00:%02x" % i, 2, i) for i in range(1, 5)
}


class EdgeGuard(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(EdgeGuard, self).__init__(*args, **kwargs)
        self.datapaths = {}
        self.mac_to_port = {}
        self.rules = RuleLayer(**_rule_kwargs())
        self.calibrating = WARMUP > 0
        self.warmup_until = None
        self.calibration = None          # set once calibration finishes
        self.arp = ArpGuard(dict(LAB_BINDINGS)) if ARP_ON else None
        self.model = self._load_model()
        self.mitigated = {}      # target -> (dpid, expiry)
        # OpenFlow packet_count is a CUMULATIVE counter, so to get a per-poll
        # packet rate we remember each flow's last count and use the delta.
        self._prev_counts = {}   # (dpid, src, dst) -> packet_count at last poll

        # Dashboard state.
        self.started = time.time()
        self.events = deque(maxlen=200)      # recent events, newest last
        self.counters = {"windows": 0, "alerts": 0, "mitigations": 0,
                         "releases": 0, "arp_violations": 0}
        self.last_window = {}                # summary of the most recent window
        self._arp_seen = 0                   # how many ARP violations reported

        wsgi = kwargs["wsgi"]
        wsgi.register(EdgeGuardREST, {"edge_guard_app": self})

        self.monitor_thread = hub.spawn(self._monitor)
        LOG.info("EdgeGuard up: mode=%s poll=%ss arp=%s model=%s",
                 MODE, POLL, ARP_ON, bool(self.model))
        LOG.info("dashboard: http://localhost:8080/  (API /edgeguard/state)")

    # ---- dashboard state ---------------------------------------------
    def _event(self, kind, **data):
        data.update(kind=kind, ts=time.time())
        self.events.append(data)

    def snapshot(self):
        """Everything the dashboard needs, as plain JSON-able data."""
        now = time.time()
        return {
            "now": now,
            "uptime_s": round(now - self.started, 1),
            "config": {"mode": MODE, "poll_s": POLL, "arp_guard": ARP_ON,
                       "model_loaded": bool(self.model),
                       "switches": len(self.datapaths),
                       "calibrating": self.calibrating,
                       "calibration": self.calibration},
            "counters": dict(self.counters),
            "last_window": self.last_window,
            "active_mitigations": [
                {"target": t, "seconds_left": round(exp - now, 1)}
                for t, (_dp, exp) in self.mitigated.items()],
            "events": list(self.events)[-60:],
        }

    def _load_model(self):
        if MODE == "rules" or joblib is None:
            return None
        if not os.path.exists(MODEL_PATH):
            LOG.warning("no model at %s; running rules-only", MODEL_PATH)
            return None
        return joblib.load(MODEL_PATH)

    # ---- switch setup ------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        ofp, psr = dp.ofproto, dp.ofproto_parser
        # table-miss: send to controller
        self.add_flow(dp, 0, psr.OFPMatch(),
                      [psr.OFPActionOutput(ofp.OFPP_CONTROLLER,
                                           ofp.OFPCML_NO_BUFFER)])
        self._install_meter(dp)

    def add_flow(self, dp, prio, match, actions, timeout=0):
        ofp, psr = dp.ofproto, dp.ofproto_parser
        inst = [psr.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(psr.OFPFlowMod(datapath=dp, priority=prio, match=match,
                                   instructions=inst, idle_timeout=timeout,
                                   hard_timeout=timeout))

    def _install_meter(self, dp):
        ofp, psr = dp.ofproto, dp.ofproto_parser
        try:
            band = psr.OFPMeterBandDrop(rate=METER_RATE_KBPS, burst_size=0)
            dp.send_msg(psr.OFPMeterMod(datapath=dp, command=ofp.OFPMC_ADD,
                                        flags=ofp.OFPMF_KBPS,
                                        meter_id=METER_ID, bands=[band]))
        except Exception as e:                     # not all OVS builds have meters
            LOG.warning("meter unsupported (%s); mitigation will drop only", e)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER and dp.id in self.datapaths:
            del self.datapaths[dp.id]

    # ---- packet-in: ARP guard + learning switch ----------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, psr = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]

        if self.arp is not None and not self.arp.allow(dp.id, in_port, msg.data):
            return                                 # dropped by ARP guard

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        self.mac_to_port.setdefault(dp.id, {})
        self.mac_to_port[dp.id][eth.src] = in_port
        out_port = self.mac_to_port[dp.id].get(eth.dst, ofp.OFPP_FLOOD)
        actions = [psr.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            # Install an IPv4-keyed flow so the per-flow stats carry
            # ipv4_src/ipv4_dst (one entry per src->dst pair). This is what the
            # detector reads; a plain eth_dst match would carry no IP fields and
            # the stats collector would skip it. Non-IP packets (e.g. ARP) still
            # fall back to the L2 match.
            ip4 = pkt.get_protocol(ipv4.ipv4)
            if ip4 is not None:
                match = psr.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                     ipv4_src=ip4.src, ipv4_dst=ip4.dst)
            else:
                match = psr.OFPMatch(eth_dst=eth.dst)
            self.add_flow(dp, 1, match, actions, timeout=30)
        dp.send_msg(psr.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                     in_port=in_port, actions=actions,
                                     data=msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None))

    # ---- monitor loop: stats -> rules -> ML -> mitigation ------------
    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                psr = dp.ofproto_parser
                dp.send_msg(psr.OFPFlowStatsRequest(dp))
            self._expire_mitigations()
            self._drain_arp_violations()
            hub.sleep(POLL)

    def _drain_arp_violations(self):
        """Turn new ARP-guard violations into dashboard events."""
        if self.arp is None:
            return
        vios = self.arp.violations
        while self._arp_seen < len(vios):
            reason, ip, mac, dpid, port = vios[self._arp_seen]
            self._arp_seen += 1
            self.counters["arp_violations"] += 1
            self._event("arp_block", reason=reason, ip=ip, mac=mac,
                        dpid=dpid, port=port)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def stats_reply(self, ev):
        dp = ev.msg.datapath
        flows = []
        new_counts = {}
        for st in ev.msg.body:
            m = st.match
            src = m.get("ipv4_src"); dst = m.get("ipv4_dst")
            if not src or not dst:
                continue
            key = (dp.id, src, dst)
            cur = st.packet_count                  # cumulative since install
            prev = self._prev_counts.get(key, 0)
            delta = cur - prev                     # packets in THIS interval
            if delta < 0:                          # flow re-installed / reset
                delta = cur
            new_counts[key] = cur
            flows.append((src, dst, delta, POLL))
        # keep only flows seen this round, so a flow that expired and later
        # reappears is treated as fresh instead of diffed against a stale count
        self._prev_counts = new_counts
        if not flows:
            return

        t0 = time.time()
        self.counters["windows"] += 1
        self.last_window = {
            "n_flows": len(flows),
            "n_src": len({f[0] for f in flows}),
            "n_dst": len({f[1] for f in flows}),
            "total_pps": round(sum(f[2] for f in flows) / POLL, 1),
        }

        # Warm-up calibration: learn benign peaks, don't detect yet.
        if self.calibrating:
            if self.warmup_until is None:
                self.warmup_until = time.time() + WARMUP
                LOG.info("calibrating thresholds for %ds on benign traffic", WARMUP)
            self.rules.observe_baseline(flows)
            self.last_window["status"] = "calibrating"
            if time.time() >= self.warmup_until:
                self.calibration = self.rules.finalize_calibration(factor=CAL_FACTOR)
                self.calibrating = False
                LOG.info("calibrated: %s", self.calibration)
                self._event("calibrated", **self.calibration)
            return

        alert = self.rules.evaluate(flows)
        if not alert:
            self.last_window["status"] = "clear"
            return
        LOG.info("rule alert: %s", alert)
        self.counters["alerts"] += 1
        self.last_window["status"] = "alert"
        self.last_window.update(src_entropy=alert["src_entropy"],
                                dst_entropy=alert["dst_entropy"])
        self._event("alert", target=alert["target"], reasons=alert["reasons"],
                    src_entropy=alert["src_entropy"],
                    dst_entropy=alert["dst_entropy"],
                    hot_dst_pps=alert["hot_dst_pps"],
                    hot_subnet_pps=alert["hot_subnet_pps"])

        if MODE != "rules":                        # stage 1 brake
            self._apply_meter(dp, alert["target"])
            self._event("meter", target=alert["target"])

        attack = True
        if MODE in ("ml", "hybrid") and self.model is not None:
            attack = self._ml_says_attack(flows, alert)

        if attack:
            latency = time.time() - t0
            self._drop(dp, alert["target"])
            self.counters["mitigations"] += 1
            self._event("mitigated", target=alert["target"],
                        reasons=alert["reasons"], latency_s=round(latency, 3))
            LOG.info("MITIGATED %s in %.3fs (%s)", alert["target"],
                     latency, ",".join(alert["reasons"]))
        else:
            self._release_meter(dp, alert["target"])
            self.counters["releases"] += 1
            self._event("released", target=alert["target"],
                        note="ML classified as benign (flash crowd)")
            LOG.info("released meter on %s (benign)", alert["target"])

    def _ml_says_attack(self, flows, alert):
        if flow_to_features is None:
            return True
        try:
            feats = flow_to_features(flows, alert)
            pred = self.model.predict([feats])[0]
            return int(pred) == 1
        except Exception as e:
            LOG.warning("ml inference failed (%s); trusting rule layer", e)
            return True

    # ---- mitigation --------------------------------------------------
    def _target_match(self, psr, target):
        if target and target.endswith("/24"):
            net = target.split("/")[0]
            return psr.OFPMatch(eth_type=0x0800, ipv4_dst=(net, "255.255.255.0"))
        return psr.OFPMatch(eth_type=0x0800, ipv4_dst=target)

    def _apply_meter(self, dp, target):
        if target is None:
            return
        ofp, psr = dp.ofproto, dp.ofproto_parser
        inst = [psr.OFPInstructionMeter(METER_ID, ofp.OFPIT_METER),
                psr.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS,
                                          [psr.OFPActionOutput(ofp.OFPP_NORMAL)])]
        dp.send_msg(psr.OFPFlowMod(datapath=dp, priority=100,
                                   match=self._target_match(psr, target),
                                   instructions=inst, idle_timeout=DROP_TIMEOUT))

    def _release_meter(self, dp, target):
        psr = dp.ofproto_parser
        dp.send_msg(psr.OFPFlowMod(datapath=dp, command=dp.ofproto.OFPFC_DELETE,
                                   out_port=dp.ofproto.OFPP_ANY,
                                   out_group=dp.ofproto.OFPG_ANY,
                                   match=self._target_match(psr, target)))

    def _drop(self, dp, target):
        if target is None:
            return
        ofp, psr = dp.ofproto, dp.ofproto_parser
        self.add_flow(dp, 200, self._target_match(psr, target), [], timeout=DROP_TIMEOUT)
        self.mitigated[target] = (dp.id, time.time() + DROP_TIMEOUT)

    def _expire_mitigations(self):
        now = time.time()
        for target, (dpid, expiry) in list(self.mitigated.items()):
            if now >= expiry:
                del self.mitigated[target]
                self._event("expired", target=target)
                LOG.info("mitigation on %s expired", target)


class EdgeGuardREST(ControllerBase):
    """Serves the dashboard page and its JSON API on the Ryu WSGI port (8080)."""

    def __init__(self, req, link, data, **config):
        super(EdgeGuardREST, self).__init__(req, link, data, **config)
        self.app = data["edge_guard_app"]

    @route("eg", "/edgeguard/state", methods=["GET"])
    def state(self, req, **kwargs):
        import json
        body = json.dumps(self.app.snapshot())
        return Response(content_type="application/json; charset=utf-8",
                        body=body.encode("utf-8"))

    @route("eg", "/", methods=["GET"])
    def index(self, req, **kwargs):
        try:
            with open(DASHBOARD_HTML, "rb") as fh:
                return Response(content_type="text/html; charset=utf-8",
                                body=fh.read())
        except OSError:
            return Response(status=404, body=b"dashboard/index.html not found")
