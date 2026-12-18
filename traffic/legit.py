#!/usr/bin/env python3
"""Legitimate traffic and flash-crowd generator (lab only).

Runs alongside every attack scenario so the defense can be measured for
false positives: a steady baseline of normal requests, plus an optional
"flash crowd" burst of many real users hitting the victims at once (for
example a sale on an e-commerce site). All traffic stays inside the lab.

On a victim host, start a sink first:
    mininet> srv1 python3 traffic/legit.py serve 80 &
From user hosts:
    mininet> usr1 python3 traffic/legit.py client 10.0.0.1 --rps 20
    mininet> usr2 python3 traffic/legit.py flashcrowd 10.0.0.1 --clients 50
"""
import argparse
import socket
import sys
import time
import threading


def serve(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(128)
    print("[serve] listening on %d" % port)
    while True:
        conn, _ = srv.accept()
        try:
            conn.recv(1024)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except Exception:
            pass
        finally:
            conn.close()


def _one_request(host, port, timeout=2.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.sendall(b"GET / HTTP/1.1\r\nHost: lab\r\n\r\n")
        s.recv(256)
        s.close()
        return True
    except Exception:
        return False


def client(host, port, rps, duration):
    ok = bad = 0
    end = time.time() + duration
    interval = 1.0 / max(1, rps)
    while time.time() < end:
        if _one_request(host, port):
            ok += 1
        else:
            bad += 1
        time.sleep(interval)
    print("[client] ok=%d failed=%d (success %.1f%%)"
          % (ok, bad, 100 * ok / max(1, ok + bad)))


def flashcrowd(host, port, clients, duration):
    """Many legitimate users arriving together — the false-positive control."""
    print("[flashcrowd] %d clients for %ds" % (clients, duration))
    threads = [threading.Thread(target=client, args=(host, port, 10, duration))
               for _ in range(clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve"); p.add_argument("port", type=int)
    p = sub.add_parser("client")
    p.add_argument("host"); p.add_argument("--port", type=int, default=80)
    p.add_argument("--rps", type=int, default=20); p.add_argument("--duration", type=int, default=60)
    p = sub.add_parser("flashcrowd")
    p.add_argument("host"); p.add_argument("--port", type=int, default=80)
    p.add_argument("--clients", type=int, default=50); p.add_argument("--duration", type=int, default=30)
    a = ap.parse_args()
    if a.cmd == "serve":
        serve(a.port)
    elif a.cmd == "client":
        client(a.host, a.port, a.rps, a.duration)
    elif a.cmd == "flashcrowd":
        flashcrowd(a.host, a.port, a.clients, a.duration)


if __name__ == "__main__":
    main()
