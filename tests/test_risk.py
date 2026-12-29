import unittest
from app.risk import risk


def e(**k):
    return {**dict(k="fw", s="out", b=0, src="192.168.9.2", dst="203.0.113.1", p=443, pr="TCP", dom="", y="web"), **k}


class Risk(unittest.TestCase):
    def test_inbound_allowed_to_a_sensitive_service_is_high(self):
        for p in (22, 23, 445, 3389, 5900, 3306, 6379, 2375, 8006):
            self.assertEqual(risk(e(s="in", p=p)), "3admin", p)

    def test_other_inbound_allowed_is_medium(self):
        self.assertEqual(risk(e(s="in", p=443)), "2in")
        self.assertEqual(risk(e(s="in", p=None, pr="ICMP")), "1")

    def test_blocked_is_low_whatever_the_port(self):
        self.assertEqual(risk(e(s="in", p=22, b=1)), "1stop")
        self.assertEqual(risk(e(p=445, b=1)), "1stop")

    def test_outbound(self):
        self.assertEqual(risk(e(p=445)), "3share")
        self.assertEqual(risk(e(p=23)), "3clear")
        self.assertEqual(risk(e(p=21)), "2clear")
        self.assertEqual(risk(e(p=3389)), "2remote")
        self.assertEqual(risk(e(p=22)), "1")
        self.assertEqual(risk(e(p=443)), "1")

    def test_local_and_dns_are_low(self):
        self.assertEqual(risk(e(s="lan", p=445)), "1")
        self.assertEqual(risk(e(s="lan", p=23)), "2clear")
        self.assertEqual(risk(e(k="dns", s="dns", p=53)), "1")

    def test_udp_on_a_tcp_port_is_not_the_service(self):
        self.assertEqual(risk(e(s="in", p=3306, pr="UDP")), "2in")
        self.assertEqual(risk(e(p=445, pr="UDP")), "1")
