"""Bilan de sécurité : constats, note et lecture des connexions entrantes, sans réseau."""
import unittest

from app import audit, factory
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

DAY = 86400


def seen(**k):
    return {"open": [], "login": [], "secure": False, "old": {}, "expired": {}, "up": True, "fail": [], **k}


def who(i="a", **k):
    return {"id": i, "ip": "192.168.1.9", "name": i, "type": "", "model": "", "family": "", "brand": "", "oui": "", "on": True, "net": "LAN", **k}


class Local(unittest.TestCase):
    """Ce que les contrôles de l'audit font apparaître."""
    def look(self, r, c=None, now=1000):
        return audit.local({"a": audit.merge(None, r, now)}, [c or who()], now)

    def test_each_kind_with_its_gravity(self):
        r = seen(open=[23, 80, 443, 3389, 6379], login=[80], old={443: ["1.0"]}, expired={443: 12})
        self.assertEqual({(x["k"], x["sev"], x.get("p")) for x in self.look(r)},
                         {("telnet", "bad", 23), ("web", "warn", 80), ("tls", "warn", 443), ("late", "warn", 443), ("desk", "warn", 3389), ("base", "bad", 6379)})

    def test_a_sign_in_page_is_fine_when_https_exists(self):
        self.assertEqual(self.look(seen(open=[80, 443], login=[80], secure=True)), [])

    def test_a_sleeping_device_is_not_declared_fixed(self):
        d = audit.merge(None, seen(open=[23]), 1000)
        for r in (None, seen(up=False)):
            e = audit.merge(d, r, 2000)
            self.assertEqual((e["seen"], e["up"], [x["k"] for x in audit.local({"a": e}, [who()], 2000)]), (1000, False, ["telnet"]))
        self.assertEqual(audit.local({"a": d}, [who()], 1000 + 8 * DAY), [])        # trop vieux pour l'affirmer encore

    def test_a_check_that_failed_keeps_what_was_known(self):
        d = audit.merge(None, seen(open=[80, 443], login=[80], old={443: ["1.0"]}), 1000)
        e = audit.merge(d, seen(open=[80, 443], fail=["tls", "web"]), 2000)
        self.assertEqual((e["old"], e["login"], e["fail"]), ({"443": ["1.0"]}, [80], ["tls", "web"]))
        self.assertEqual(audit.merge(d, seen(open=[80, 443]), 2000)["old"], {})

    def test_looking_wider_is_not_finding_something_new(self):
        d = audit.merge(None, seen(open=[22]), 1000)
        d = audit.merge(d, seen(open=[22, 23, 8123], wide=True), 2000)
        self.assertEqual(audit.fresh(d, 2100), [23]); self.assertEqual(d["open"], [22, 23, 8123])
        d = audit.merge(d, seen(open=[22, 23, 3000, 8123], wide=True), 3000); self.assertEqual(audit.fresh(d, 3100), [23, 3000])
        d = audit.merge(d, seen(open=[22, 23]), 4000)       # retour à la liste habituelle : ce qui n'est plus regardé s'oublie
        self.assertEqual((d["open"], sorted(d["ports"])), ([22, 23], ["22", "23"]))
        d = audit.merge(audit.merge(d, seen(open=[8123], wide=True), 5000), seen(open=[22], fail=["ports"]), 6000)
        self.assertNotIn(8123, d["open"])

    def test_a_port_is_new_only_after_the_first_check(self):
        d = audit.merge(None, seen(open=[22]), 0)
        self.assertEqual(audit.fresh(d, 0), [])
        d = audit.merge(d, seen(open=[22, 8080]), DAY)
        self.assertEqual((audit.fresh(d, DAY), audit.fresh(d, 9 * DAY)), ([8080], []))
        self.assertEqual([(x["k"], x["ports"]) for x in audit.local({"a": d}, [who()], DAY)], [("newport", [8080])])

    def test_a_port_closed_for_a_night_is_not_new_again(self):
        d = audit.merge(None, seen(open=[22, 80]), 0)
        d = audit.merge(d, seen(open=[22]), DAY); d = audit.merge(d, seen(open=[22, 80]), 2 * DAY)
        self.assertEqual(audit.fresh(d, 2 * DAY), [])
        d = audit.merge(d, seen(open=[22]), 3 * DAY); d = audit.merge(d, seen(open=[22]), 11 * DAY); d = audit.merge(d, seen(open=[22, 80]), 12 * DAY)
        self.assertEqual(audit.fresh(d, 12 * DAY), [80])

    def test_computers_and_objects_together(self):
        l = [who("a", type="laptop"), who("b", type="iot"), who("c", type="camera", net="IoT"), who("d", type="camera", on=False, net="LAN2"), who("e", type="nas", net="LAN2")]
        self.assertEqual([(x["k"], x["sev"], x["name"], x["n"]) for x in audit.mixed(l)], [("mix", "info", "LAN", 1)])

    def test_factory_password_is_a_reminder_by_family(self):
        l = audit.shipped([who("a", brand="Hikvision", type="camera"), who("b", oui="Hewlett Packard", type="laptop"), who("c", oui="Hewlett Packard", type="printer"), who("d", name="Hikvision")])
        self.assertEqual([(x["k"], x["sev"], x["id"]) for x in l], [("factory", "warn", "a"), ("factory", "warn", "c")])

    def test_the_catalogue_holds_no_password(self):
        for x in factory.FAMILIES:
            self.assertEqual(len(x), 3)
            self.assertNotRegex(" ".join((x[0], x[1])).lower(), r"admin|root|1234|passw|user")


class Judge(unittest.TestCase):
    def test_accepted_findings_leave_the_score_but_stay(self):
        l = [{"k": "telnet", "sev": "bad", "id": "a", "p": 23}, {"k": "nocode", "sev": "warn"}]
        got = audit.accept(l, {"telnet:a:23": {"ok": 5, "why": "labo", "sev": "bad"}})
        self.assertEqual([x.get("ok") for x in got], [{"t": 5, "why": "labo"}, None])
        self.assertEqual((audit.score(got, OK), got[1]["key"]), (93, "nocode::"))

    def test_acceptance_does_not_cover_something_worse_or_wider(self):
        l = audit.accept([{"k": "cert", "sev": "bad", "name": "x"}], {"cert:x:": {"ok": 5, "why": "", "sev": "warn"}})
        self.assertNotIn("ok", l[0])
        self.assertNotEqual(audit.key({"k": "plain", "names": ["A"]}), audit.key({"k": "plain", "names": ["A", "B"]}))

    def test_many_alike_devices_do_not_sink_the_score(self):
        l = [{"k": "web", "sev": "warn", "id": str(i), "p": 80} for i in range(20)]
        self.assertEqual(audit.score(l, OK), 100 - 7 - 19)
        self.assertLess(audit.score([{"k": "telnet", "sev": "bad", "id": str(i)} for i in range(3)], OK), 75)

    def test_waiting_after_a_restart_is_not_a_missing_log(self):
        l = audit.findings({**OK, "firewall": False, "wait": True})
        self.assertEqual(([x["k"] for x in l], audit.score(l, {**OK, "firewall": False})), (["wait"], None))



if __name__ == "__main__":
    unittest.main()
