"""ARP guard + source-address validation (module 5).

Works like Dynamic ARP Inspection, but in the controller. Every ARP
packet is checked against a trusted IP-MAC-port binding table; packets
that do not match are dropped and the source port is flagged. The same
binding table backs a BCP38-style check on regular IP packets, so a
host cannot send traffic with a source IP that does not belong to its
port.

The binding table is seeded from a static file (in a real network it
would come from DHCP snooping). For the lab we load the known hosts.
"""
from ryu.lib.packet import packet, ethernet, arp, ipv4, ether_types


class ArpGuard:
    def __init__(self, bindings=None):
        # bindings: {ip: (mac, dpid, port)}
        self.bindings = bindings or {}
        self.violations = []   # (reason, ip, mac, dpid, port)

    def learn(self, ip, mac, dpid, port):
        """Trust-on-first-use seeding (used only before attacks start)."""
        self.bindings.setdefault(ip, (mac, dpid, port))

    def _record(self, reason, ip, mac, dpid, port):
        self.violations.append((reason, ip, mac, dpid, port))

    def check_arp(self, dpid, in_port, pkt):
        """Return True to allow, False to drop."""
        a = pkt.get_protocol(arp.arp)
        if a is None:
            return True
        claimed_ip, claimed_mac = a.src_ip, a.src_mac
        bound = self.bindings.get(claimed_ip)
        if bound is None:
            # Unknown IP claiming to exist: drop in strict mode.
            self._record("arp_unknown_ip", claimed_ip, claimed_mac, dpid, in_port)
            return False
        bmac, bdpid, bport = bound
        if (claimed_mac != bmac) or (dpid != bdpid) or (in_port != bport):
            # Someone is claiming an IP that lives on another port/mac.
            self._record("arp_spoof", claimed_ip, claimed_mac, dpid, in_port)
            return False
        return True

    def check_ip_source(self, dpid, in_port, pkt):
        """BCP38: the source IP must match the port it arrived on."""
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None:
            return True
        bound = self.bindings.get(ip.src)
        if bound is None:
            self._record("src_unknown", ip.src, None, dpid, in_port)
            return False
        _, bdpid, bport = bound
        if dpid != bdpid or in_port != bport:
            self._record("src_spoof", ip.src, None, dpid, in_port)
            return False
        return True

    def allow(self, dpid, in_port, data):
        """Convenience: parse a raw frame and apply both checks."""
        pkt = packet.Packet(data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return True
        if eth.ethertype == ether_types.ETH_TYPE_ARP:
            return self.check_arp(dpid, in_port, pkt)
        if eth.ethertype == ether_types.ETH_TYPE_IP:
            return self.check_ip_source(dpid, in_port, pkt)
        return True
