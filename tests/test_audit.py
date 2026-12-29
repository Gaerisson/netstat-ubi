"""Bilan de sécurité : constats, note et lecture des connexions entrantes, sans réseau."""
import unittest

from app.audit import KIND, doors, findings, score

OK = {"heard": True, "firewall": True, "exposed": [], "opened": [], "threats": {}, "certs": [], "updates": [], "plain": [], "community": [], "code": True, "write": True}


def kinds(**k):
    return [(x["k"], x["sev"]) for x in findings({**OK, **k})]


def row(cc="FR", b=0, redir=0, n=1, t=5, src="203.0.113.5", p=443):
    return {"src": src, "cc": cc, "p": p, "pr": "TCP", "dst": "192.0.2.10", "rule": "r", "b": b, "redir": redir, "n": n, "t0": 1, "t": t}


class Findings(unittest.TestCase):
    def test_a_quiet_network_has_nothing_to_report(self):
        self.assertEqual(findings(OK), [])
        self.assertEqual(score([], OK), 100)

    def test_clear_text_connections_name_the_device_and_the_port(self):
        r = findings({**OK, "exposed": [{"src": "192.0.2.4", "dst": "203.0.113.9", "p": 23, "x": "3clear", "n": 7, "t": 9}, {"src": "192.0.2.4", "dst": "203.0.113.9", "p": 21, "x": "2clear", "n": 2, "t": 8}]})
        self.assertEqual([(x["k"], x["sev"], x["ip"], x["p"], x["n"]) for x in r], [("clear", "bad", "192.0.2.4", 23, 7), ("clear", "warn", "192.0.2.4", 21, 2)])

    def test_shares_remote_desktop_and_administration_from_outside(self):
        x = lambda c, p, src="192.0.2.4", dst="203.0.113.9": {"src": src, "dst": dst, "p": p, "x": c, "n": 1, "t": 1}
        self.assertEqual(kinds(exposed=[x("2remote", 3389), x("3share", 445), x("3admin", 22, "203.0.113.9", "192.0.2.4")]), [("share", "bad"), ("admin", "bad"), ("remote", "warn")])
        r = findings({**OK, "exposed": [x("3admin", 22, "203.0.113.9", "192.0.2.4")]})
        self.assertEqual(r[0]["ip"], "192.0.2.4")       # l'appareil à protéger est celui qui reçoit

    def test_a_short_lived_certificate_is_late_only_in_its_last_quarter(self):
        """Certificats de 6 jours et demi : à 3 jours de la fin, ils ne sont pas en retard."""
        self.assertEqual(kinds(certs=[{"name": "a.example", "days": 3, "life": 160 / 24}]), [])
        self.assertEqual(kinds(certs=[{"name": "a.example", "days": 1, "life": 160 / 24}]), [("cert", "warn")])
        self.assertEqual(kinds(certs=[{"name": "a.example", "days": 13, "life": 90}, {"name": "b.example", "days": 13, "life": None}]), [("cert", "warn")] * 2)

    def test_open_ports_certificates_updates_and_threats(self):
        self.assertEqual(kinds(opened=[{"rule": "web", "p": 443, "n": 4, "ips": 2, "t": 1}]), [("open", "info")])
        self.assertEqual(kinds(certs=[{"name": "a.example", "days": -1}, {"name": "b.example", "days": 5}, {"name": "c.example", "days": 40}]), [("cert", "bad"), ("cert", "warn")])
        self.assertEqual(kinds(updates=["Borne"], threats={"bad": 2, "warn": 1}), [("threat", "bad"), ("threat", "warn"), ("update", "info")])

    def test_netstat_own_setup_is_checked_too(self):
        self.assertEqual(kinds(plain=["adguard"], community=["Switch"], code=False), [("nocode", "warn"), ("plain", "warn"), ("community", "info")])
        self.assertEqual(kinds(code=False, write=False), [])        # sans clé d'écriture, le code ne protège rien

    def test_a_missing_firewall_log_leaves_no_score(self):
        f = {**OK, "firewall": False}
        self.assertEqual(findings(f)[0]["k"], "nolog")
        self.assertIsNone(score(findings(f), f))

    def test_score_goes_down_with_gravity_and_never_below_zero(self):
        s = lambda *l: score([{"k": "x", "sev": v} for v in l], OK)
        self.assertEqual((s("info"), s("warn"), s("bad"), s("bad", "warn", "info")), (99, 93, 80, 72))
        self.assertEqual(s(*["bad"] * 9), 0)


class Doors(unittest.TestCase):
    geo = {"on": True, "allow": True, "countries": ["FR"], "in": True}

    def test_log_states(self):
        s = lambda rows, fw=True: doors(rows, None, fw)["log"]
        self.assertEqual((s([], False), s([]), s([row()]), s([row(b=1)]), s([row(), row(b=1)])), ("none", "empty", "passed", "blocked", "both"))

    def test_a_port_forward_trace_is_not_an_accepted_connection(self):
        d = doors([row("CN", redir=1), row("CN", b=1)], self.geo, True)
        self.assertEqual((d["passed"], d["blocked"], d["traces"]), (0, 1, 1))
        self.assertEqual((d["abroad"], d["log"]), ([], "blocked"))
        self.assertEqual(doors([row("CN", redir=1)], self.geo, True)["log"], "traces")

    def test_foreign_countries_that_got_through_despite_the_restriction(self):
        d = doors([row("FR"), row("DE", n=3), row("CN", b=1), row("")], self.geo, True)
        self.assertEqual(d["abroad"], [["DE", 3]])
        self.assertEqual(d["knocking"], [["CN", 1]])

    def test_a_blocking_list_reads_the_other_way_round(self):
        d = doors([row("FR"), row("CN")], {**self.geo, "allow": False, "countries": ["CN"]}, True)
        self.assertEqual(d["abroad"], [["CN", 1]])

    def test_without_an_active_restriction_nothing_is_said_to_be_abroad(self):
        for g in (None, {**self.geo, "on": False}, {**self.geo, "in": False}):
            self.assertEqual(doors([row("CN")], g, True)["abroad"], [])


class Page(unittest.TestCase):
    """La page doit savoir expliquer chaque constat et mener à une section qui existe."""

    def test_every_finding_has_a_text_and_a_valid_link(self):
        import re
        from pathlib import Path
        root = Path(__file__).parents[1] / "app"
        page, sets = ((root / "static/js/pages" / n).read_text(encoding="utf8") for n in ("security.js", "settings.js"))
        code = (root / "audit.py").read_text(encoding="utf8")
        kinds = set(re.findall(r'add\("(\w+)"', code)) | {k for k, _ in KIND.values()}
        self.assertEqual(kinds - set(re.findall(r"^  (\w+): \(\) => \[", page, re.M)), set())
        self.assertEqual(set(re.findall(r"#/settings/(\w+)", page)) - set(re.findall(r"^  (\w+): \[\(\) => L", sets, re.M)), set())


if __name__ == "__main__":
    unittest.main()
