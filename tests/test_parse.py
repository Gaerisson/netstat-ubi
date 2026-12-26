import calendar, time, unittest
from app.parse import parse

H = "<45>Dec 26 01:48:32 GW GW "
ALLOW = H + '[LAN_WAN-A-10004] DESCR="Allow Internet" IN=br0 OUT=eth6 MAC=x SRC=192.168.1.50 DST=203.0.113.5 LEN=52 TTL=127 PROTO=TCP SPT=56632 DPT=8006 SEQ=1 SYN URGP=0'
BLOCK = H + '[LAN_WAN-D-10003] DESCR="Block cameras" IN=br0 OUT=eth6 MAC=x SRC=192.168.1.60 DST=203.0.113.9 LEN=90 PROTO=UDP SPT=47280 DPT=53 LEN=70'
MASQ = H + '[POSTROUTING-MASQUERADE-6] DESCR="PortForward MASQUERADE [Web proxy " IN= OUT=br0 SRC=192.168.1.2 DST=192.168.1.3 PROTO=TCP SPT=1 DPT=443'
DNAT = H + '[PREROUTING-DNAT-5] DESCR="PortForward DNAT [Web proxy / HTTPS" IN=br0 OUT= MAC=x SRC=192.168.1.7 DST=198.51.100.1 PROTO=TCP SPT=5 DPT=443 SYN'


def at(y, *a):
    return time.mktime((y, *a, 0, 0, -1))


class Parse(unittest.TestCase):
    now = at(2026, 12, 26, 1, 48, 33)

    def test_allowed(self):
        e = parse(ALLOW, self.now)
        self.assertEqual((e["b"], e["s"], e["src"], e["dst"], e["p"], e["sp"], e["pr"], e["rule"]),
                         (0, "out", "192.168.1.50", "203.0.113.5", 8006, 56632, "TCP", "Allow Internet"))
        self.assertEqual(e["t"], int(at(2026, 12, 26, 1, 48, 32) * 1000))

    def test_blocked_and_rejected(self):
        self.assertEqual(parse(BLOCK, self.now)["b"], 1)
        self.assertEqual(parse(BLOCK.replace("-D-", "-R-"), self.now)["b"], 1)

    def test_masquerade_ignored(self):
        self.assertEqual(parse(MASQ, self.now), "ignore")

    def test_dnat_from_lan_is_not_incoming(self):
        e = parse(DNAT, self.now)
        self.assertEqual((e["s"], e["b"], e["rule"], e["redir"]), ("lan", 0, "Web proxy / HTTPS", 1))
        self.assertEqual(parse(DNAT.replace("IN=br0", "IN=eth6"), self.now)["s"], "in")

    def test_incoming_block(self):
        self.assertEqual(parse(BLOCK.replace("LAN_WAN", "WAN_LOCAL"), self.now)["s"], "in")
        self.assertEqual(parse(BLOCK.replace("LAN_WAN", "LAN_LOCAL"), self.now)["s"], "lan")

    def test_ipv6_and_icmp(self):
        e = parse(ALLOW.replace("203.0.113.5", "2001:db8::5"), self.now)
        self.assertEqual(e["dst"], "2001:db8::5")
        e = parse(H + '[WAN_LOCAL-D-1] DESCR="x" IN=eth6 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=ICMP TYPE=8 CODE=0', self.now)
        self.assertIsNone(e["p"])

    def test_unknown_and_truncated(self):
        for raw in ("", "bruit", H + "dnsmasq[1]: query", ALLOW[:70], ALLOW.replace("SRC=192.168.1.50", "SRC=pas-une-ip"),
                    ALLOW.replace("LAN_WAN-A-10004", "AUTRE")):
            self.assertIsNone(parse(raw, self.now), raw)

    def test_bad_port_and_hostile_name(self):
        e = parse(ALLOW.replace("DPT=8006", "DPT=99999999"), self.now)
        self.assertIsNone(e["p"])
        e = parse(ALLOW.replace("Allow Internet", '<img src=x onerror=alert(1)>'), self.now)
        self.assertEqual(e["rule"], "<img src=x onerror=alert(1)>")

    def test_new_year(self):
        e = parse(ALLOW.replace("Dec 26 01:48:32", "Dec 31 23:59:59"), at(2027, 1, 1, 0, 0, 2))
        self.assertEqual(e["t"], int(at(2026, 12, 31, 23, 59, 59) * 1000))


if __name__ == "__main__":
    unittest.main()
