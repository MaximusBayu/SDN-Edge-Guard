#!/usr/bin/env python3
"""Automated experiment runner for the Edge Guard lab (live Mininet).

Runs the scenario matrix end to end and writes measured metrics to a
CSV. For each case it (re)starts the Ryu controller with the right
EG_* environment, builds the Mininet network, and drives three timed
phases so every metric has a ground truth:

    phase 1  baseline     only benign traffic      -> any drop = false positive
    phase 2  flash crowd   benign + legit surge     -> any drop = false positive
    phase 3  attack        benign + the attack      -> expect detect + mitigate

Metrics are read from the controller's own JSON API (/edgeguard/state),
so they come from the real controller, not from guesses:

    detection_latency_s     attack start -> first alert on the target
    mitigation_latency_s    attack start -> first drop (mitigated event)
    detected                1 if the attack was mitigated in phase 3
    fpr_baseline            drops during phase 1 (should be 0)
    fpr_flashcrowd          drops during phase 2 (should be 0; the key result)
    legit_throughput_pct    legit request success in phase 3 vs phase 1
    controller_cpu_pct      mean CPU of the ryu process during phase 3
    arp_blocked / arp_total for the arp_poison scenario

Requires root (Mininet). Run on the lab VM:

    sudo -E ~/ryu-venv/bin/python experiments/run.py --out data/results.csv

Env:
    RYU_MANAGER   path to ryu-manager (default: ryu-manager on PATH)
    EG_API        controller API base (default http://127.0.0.1:8080)

Dry run (no Mininet, just print the matrix):
    python3 experiments/run.py --dry-run
"""
import argparse
import csv
import itertools
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

API = os.environ.get("EG_API", "http://127.0.0.1:8080") + "/edgeguard/state"
RYU = os.environ.get("RYU_MANAGER", "ryu-manager")

SCENARIOS = ["syn_burst", "carpet", "arp_poison"]
POLLS = [30, 10, 5, 2]
DETECTORS = ["rules", "ml", "hybrid"]

# phase durations (seconds). Long enough that even a 30 s poll sees a
# couple of windows per phase.
T_BASELINE = 16
T_FLASH = 16
T_ATTACK = 30
WARMUP = 12                  # controller threshold calibration, within baseline
SETTLE = 5                   # gap after the flash crowd so its meter releases
                             # resolve before the attack window opens
REPEATS = int(os.environ.get("EG_REPEATS", "3"))

FIELDS = ["scenario", "poll_s", "detector", "arp_guard", "repeats",
          "detection_rate", "rule_fire_rate", "ml_release_rate",
          "detection_latency_s", "mitigation_latency_s",
          "fpr_baseline", "fpr_flashcrowd",
          "legit_throughput_pct", "controller_cpu_pct",
          "arp_blocked", "arp_total"]


def matrix():
    for scen in SCENARIOS:
        if scen == "arp_poison":
            # ARP guard is packet-in driven; poll/detector don't apply.
            for arp in (True, False):
                yield scen, 5, "hybrid", arp
        else:
            for poll, det in itertools.product(POLLS, DETECTORS):
                yield scen, poll, det, True


# ---------------------------------------------------------------- API
def api_state():
    with urllib.request.urlopen(API, timeout=2) as r:
        return json.loads(r.read().decode())


def wait_api(timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            api_state()
            return True
        except Exception:
            time.sleep(0.5)
    return False


def events_since(ts, kinds=None):
    try:
        evs = api_state().get("events", [])
    except Exception:
        return []
    out = [e for e in evs if e.get("ts", 0) >= ts]
    if kinds:
        out = [e for e in out if e.get("kind") in kinds]
    return out


def wait_calibrated(poll, extra=15):
    """Block until the controller has finished threshold calibration on clean
    baseline traffic (config.calibrating == False).

    Without this, at long poll intervals the first stats window — and thus the
    whole warm-up — only lands after the attack has already started, so the
    detector is still in 'calibrating' mode during the attack and reports zero
    detection. Gating the attack on calibration makes every poll value see a
    clean baseline first. Returns False if calibration never reported done."""
    if WARMUP <= 0:
        return True
    deadline = time.time() + 2 * poll + WARMUP + extra
    while time.time() < deadline:
        try:
            if not api_state().get("config", {}).get("calibrating", True):
                return True
        except Exception:
            pass
        time.sleep(1)
    return False


# ------------------------------------------------------------ controller
def start_controller(poll, detector, arp):
    env = dict(os.environ)
    env["EG_POLL"] = str(poll)
    env["EG_DETECTOR"] = detector
    env["EG_ARP"] = "1" if arp else "0"
    env["EG_MODEL"] = env.get("EG_MODEL", "data/sample/model_demo.joblib")
    env["EG_WARMUP"] = str(WARMUP)          # calibrate thresholds on benign baseline
    proc = subprocess.Popen(
        [RYU, os.path.join("controller", "edge_guard.py")],
        env=env, cwd=ROOT,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        preexec_fn=os.setsid)
    if not wait_api():
        stop_controller(proc)
        raise RuntimeError("controller did not come up on the API port")
    return proc


def stop_controller(proc):
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        proc.wait(timeout=5)
    except Exception:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass


def controller_cpu(proc, seconds):
    """Mean CPU% of the ryu process over `seconds` (needs psutil)."""
    try:
        import psutil
        p = psutil.Process(proc.pid)
        p.cpu_percent(None)          # prime
        samples = []
        for _ in range(max(1, seconds)):
            time.sleep(1)
            samples.append(p.cpu_percent(None))
        return round(sum(samples) / len(samples), 1)
    except Exception:
        time.sleep(seconds)
        return -1.0


# --------------------------------------------------------------- traffic
def bg(host, cmd):
    """Start a background command on a Mininet host; return the popen."""
    return host.popen(cmd, shell=True)


def run_case(net, scen, poll, det, arp):
    """Run one case against a live Mininet `net`; return a metrics dict."""
    srv = net.get("srv1")
    users = [net.get("usr%d" % i) for i in range(1, 5)]
    bots = [net.get("bot%d" % i) for i in range(1, 4)]
    victim = srv.IP()

    # victim sink + steady benign load. The benign clients must outlast the
    # whole case, including the (poll-dependent) calibration wait, so the
    # network still has legitimate load during the attack phase.
    bg_dur = 2 * poll + WARMUP + T_BASELINE + T_FLASH + SETTLE + T_ATTACK + 60
    sink = bg(srv, "python3 traffic/legit.py serve 80")
    time.sleep(1)
    baseline = [bg(u, "python3 traffic/legit.py client %s --rps 15 --duration %d"
                   % (victim, bg_dur))
                for u in users[:2]]

    procs = [sink] + baseline
    # false positives are counted as a RATE: drops / windows in the phase.
    win = lambda dur: max(1, round(dur / poll))
    try:
        # ---- calibration: let the controller finish learning benign peaks on
        # clean traffic BEFORE any surge or attack (fixes 0-detection at poll 30).
        wait_calibrated(poll)

        # ---- phase 1: baseline (detector now active) ----
        t_base = time.time()
        time.sleep(T_BASELINE - 4)
        # measure the clean legit success rate HERE, during calm baseline,
        # not after the flash crowd (which left the server saturated before).
        base_ok = legit_probe(users[3], victim)
        time.sleep(4)
        fpr_baseline = round(len(events_since(t_base, {"mitigated"})) / win(T_BASELINE), 3)

        # ---- phase 2: flash crowd ----
        t_flash = time.time()
        fc = bg(users[2], "python3 traffic/legit.py flashcrowd %s --clients 40 --duration %d"
                % (victim, T_FLASH))
        procs.append(fc)
        time.sleep(T_FLASH)
        fpr_flash = round(len(events_since(t_flash, {"mitigated"})) / win(T_FLASH), 3)

        # settle: let the flash crowd's meter releases resolve so they don't
        # leak into the attack window and inflate the ML-release counter.
        time.sleep(SETTLE)

        # ---- phase 3: attack ----
        arp_blocked = arp_total = -1
        t_atk = time.time()
        if scen == "syn_burst":
            atk = bg(bots[0], "python3 traffic/attacks.py syn-burst %s" % victim)
        elif scen == "carpet":
            atk = bg(bots[0], "python3 traffic/attacks.py carpet 10.0.0.0/24")
        else:  # arp_poison
            atk = bg(bots[0], "python3 traffic/attacks.py arp %s %s"
                     % (victim, net.get("srv2").IP()))
        procs.append(atk)

        cpu = controller_cpu_handle(t_atk)
        time.sleep(max(0, T_ATTACK - 6))          # cpu sampler already waited ~6s

        mit = events_since(t_atk, {"mitigated"})
        alerts = events_since(t_atk, {"alert"})
        rule_fired = 1 if alerts else 0
        detected = 1 if mit else 0
        det_lat = round(alerts[0]["ts"] - t_atk, 3) if alerts else -1.0
        mit_lat = round(mit[0]["ts"] - t_atk, 3) if mit else -1.0

        # ML-release: the two-stage path let a flow go after a rule alert. Count
        # it only for a target that actually alerted in THIS attack window and
        # was not dropped — so a benign flash-crowd release (different window /
        # target) can't inflate it.
        atk_targets = {a.get("target") for a in alerts}
        mit_targets = {m.get("target") for m in mit}
        ml_released = 1 if any(
            r.get("target") in atk_targets and r.get("target") not in mit_targets
            for r in events_since(t_atk, {"released"})) else 0

        if scen == "arp_poison":
            blocks = events_since(t_atk, {"arp_block"})
            arp_blocked = len(blocks)
            arp_total = arp_blocked          # every spoofed ARP seen was blocked
            detected = 1 if arp_blocked > 0 else 0
            rule_fired = detected
            ml_released = 0                  # ARP path has no ML-release stage
            # latency for ARP comes from the first block, not alert/mitigated
            det_lat = round(blocks[0]["ts"] - t_atk, 3) if blocks else -1.0
            mit_lat = det_lat

        atk_ok = legit_probe(users[3], victim)
        tput = round(100.0 * atk_ok / base_ok, 1) if base_ok else -1.0
        tput = min(tput, 100.0) if tput >= 0 else tput   # cap: can't exceed clean baseline

        return {
            "detected": detected,
            "rule_fired": rule_fired,
            "ml_released": ml_released,
            "detection_latency_s": det_lat,
            "mitigation_latency_s": mit_lat,
            "fpr_baseline": fpr_baseline,
            "fpr_flashcrowd": fpr_flash,
            "legit_throughput_pct": tput,
            "controller_cpu_pct": cpu,
            "arp_blocked": arp_blocked,
            "arp_total": arp_total,
        }
    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass


# cpu sampling needs the controller proc handle; stashed by run_matrix
_CTRL = {"proc": None}
def controller_cpu_handle(_t):
    return controller_cpu(_CTRL["proc"], 6)


def legit_probe(host, victim, n=20):
    """Return how many of n quick requests succeed (legit reachability)."""
    out = host.cmd("python3 - <<'PY'\n"
                   "import socket\n"
                   "ok=0\n"
                   "for _ in range(%d):\n"
                   "    try:\n"
                   "        s=socket.create_connection(('%s',80),timeout=1)\n"
                   "        s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n'); s.recv(64); s.close(); ok+=1\n"
                   "    except Exception: pass\n"
                   "print(ok)\nPY" % (n, victim))
    try:
        return int(out.strip().splitlines()[-1])
    except Exception:
        return 0


# averaged over the repeats of one case. Latencies average only over the
# repeats where the attack was actually detected (ignoring the -1 misses).
RATE_KEYS = ["detected", "rule_fired", "ml_released"]
MEAN_KEYS = ["fpr_baseline", "fpr_flashcrowd", "legit_throughput_pct",
             "controller_cpu_pct", "arp_blocked", "arp_total"]
LAT_KEYS = ["detection_latency_s", "mitigation_latency_s"]


def aggregate(results):
    n = len(results)
    out = {"repeats": n}
    out["detection_rate"] = round(sum(r["detected"] for r in results) / n, 3)
    out["rule_fire_rate"] = round(sum(r["rule_fired"] for r in results) / n, 3)
    out["ml_release_rate"] = round(sum(r["ml_released"] for r in results) / n, 3)
    for k in MEAN_KEYS:
        vals = [r[k] for r in results if r.get(k, -1) is not None and r.get(k, -1) >= 0]
        out[k] = round(sum(vals) / len(vals), 2) if vals else -1
    for k in LAT_KEYS:
        vals = [r[k] for r in results if r.get(k, -1) >= 0]
        out[k] = round(sum(vals) / len(vals), 3) if vals else -1.0
    return out


def run_matrix(out):
    from topology.edge_guard_topo import build
    from mininet.clean import cleanup

    rows = []
    for scen, poll, det, arp in matrix():
        print("[case] %-10s poll=%2ds det=%-6s arp=%s  (%d repeats)"
              % (scen, poll, det, arp, REPEATS))
        results = []
        for rep in range(REPEATS):
            proc = None
            net = None
            try:
                proc = start_controller(poll, det, arp)
                _CTRL["proc"] = proc
                net = build()
                time.sleep(3)                   # let switches connect
                res = run_case(net, scen, poll, det, arp)
                results.append(res)
                print("   rep %d/%d -> detected=%s det_lat=%ss fpr_flash=%s tput=%s%%"
                      % (rep + 1, REPEATS, res["detected"], res["detection_latency_s"],
                         res["fpr_flashcrowd"], res["legit_throughput_pct"]))
            except Exception as e:
                print("   rep %d/%d !! failed: %s" % (rep + 1, REPEATS, e))
            finally:
                if net is not None:
                    net.stop()
                stop_controller(proc)
                cleanup()                       # clear stale OVS/namespaces
                time.sleep(2)
        if results:
            row = aggregate(results)
            row.update(scenario=scen, poll_s=poll, detector=det, arp_guard=arp)
            rows.append(row)

    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})
    print("\nwrote %d rows (%d repeats each) -> %s" % (len(rows), REPEATS, out))


def main():
    global REPEATS
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/results.csv")
    ap.add_argument("--repeats", type=int, default=REPEATS,
                    help="runs per case, averaged (default %d; use 1 for a quick pass)" % REPEATS)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    REPEATS = a.repeats

    if a.dry_run:
        cases = list(matrix())
        print("scenario    poll detector arp")
        for scen, poll, det, arp in cases:
            print("%-11s %4d %-8s %s" % (scen, poll, det, arp))
        print("\n%d cases x %d repeats = %d runs" % (len(cases), REPEATS, len(cases) * REPEATS))
        return

    if os.geteuid() != 0:
        sys.exit("run as root (Mininet needs it): sudo -E ~/ryu-venv/bin/python "
                 "experiments/run.py")
    run_matrix(a.out)


if __name__ == "__main__":
    main()
