#!/usr/bin/env python3
"""Mininet topology for the SDN Edge Guard lab.

An ISP-style edge: user hosts and attacker hosts hang off an edge
switch (s1); the victim /24 servers hang off a core switch (s2). Both
switches are controlled by the Ryu Edge Guard app on 127.0.0.1:6653.

Run:  sudo python3 topology/edge_guard_topo.py
Then use the Mininet CLI, or `source experiments/demo.mn`.

Isolated lab only: there is no NAT and no route to the internet.
"""
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel, info

N_USERS = 4          # legitimate users / flash crowd
N_ATTACKERS = 3      # bots
N_VICTIMS = 4        # servers in the protected /24 (10.0.0.0/24)


def build():
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                  autoSetMacs=True, autoStaticArp=False)

    info("*** Adding controller\n")
    c0 = net.addController("c0", controller=RemoteController,
                           ip="127.0.0.1", port=6653)

    info("*** Adding switches\n")
    # OpenFlow 1.3 is required for meters (the rate-limit mitigation).
    edge = net.addSwitch("s1", protocols="OpenFlow13")
    core = net.addSwitch("s2", protocols="OpenFlow13")
    net.addLink(edge, core, bw=100)   # 100 Mbit edge-core trunk

    info("*** Adding victim servers (protected /24)\n")
    for i in range(1, N_VICTIMS + 1):
        h = net.addHost("srv%d" % i, ip="10.0.0.%d/24" % i)
        net.addLink(h, core, bw=100)

    info("*** Adding legitimate users\n")
    for i in range(1, N_USERS + 1):
        h = net.addHost("usr%d" % i, ip="10.0.1.%d/24" % i)
        net.addLink(h, edge, bw=50)

    info("*** Adding attacker hosts (lab only)\n")
    for i in range(1, N_ATTACKERS + 1):
        h = net.addHost("bot%d" % i, ip="10.0.2.%d/24" % i)
        net.addLink(h, edge, bw=50)

    net.build()
    c0.start()
    edge.start([c0])
    core.start([c0])
    return net


if __name__ == "__main__":
    setLogLevel("info")
    net = build()
    info("\n*** Edge Guard lab ready. Victim subnet: 10.0.0.0/24\n")
    info("*** Users: 10.0.1.0/24   Attackers: 10.0.2.0/24\n\n")
    CLI(net)
    net.stop()
