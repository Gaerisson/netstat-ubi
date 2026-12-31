"""Actions UniFi vues du navigateur : verrou, réglages protégés, aperçu puis écriture, sur une passerelle inventée servie en HTTP."""
import threading
import json, os, time, unittest
from app.config import Config
from app.net import HttpError
from demo.fake import serve
from demo.gateway import Gateway
from tests.test_server import Web

A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
KEY, CODE = "cle-d-ecriture-fictive", "123456"
RULE = {"name": "Site", "enabled": True, "pfwd_interface": "wan", "src": "any", "dst_port": "443", "fwd": "192.0.2.10", "fwd_port": "443", "proto": "tcp"}


class Control(Web):
    on = True

    def prepare(self, path): Config(path).set_open()

    def setUp(self):
        super().setUp()
        sta = [{"mac": A, "ip": "192.0.2.50", "name": "PC", "is_wired": True}, {"mac": B, "ip": "192.0.2.51", "name": "TV", "is_wired": True}]
        self.gw = Gateway(users=[{"mac": A, "name": "PC"}, {"mac": B, "name": "TV"}], rules=[RULE],
                          base=lambda p: {"meta": {"rc": "ok"}, "data": sta if p.endswith("/sta") else []})
        self.url = serve(self.gw.handle)
        self.app.actions.wait = .01
        self.app.update({"unifi": {"enabled": True, "url": self.url, "key": "cle-de-lecture"}})
        if self.on:
            self.app.conf.set_code(CODE)
            self.app.conf.update({"actions": {"enabled": True, "key": KEY}})

    def unlock(self, code=CODE):
        r, _ = self.req("POST", "/api/act/unlock", {"code": code})
        return r.status, (r.getheader("Set-Cookie") or "")

    def cookie(self):
        s, c = self.unlock(); self.assertEqual(s, 200)
        self.assertIn("HttpOnly", c); self.assertIn("SameSite=Strict", c); self.assertIn("Max-Age=600", c)
        return c.split(";")[0]

    def scan(self, **b):
        self.app.scan.rate = 5000; self.seen = []; self.app.scan.probe = lambda ip: self.seen.append(ip)
        r = self.js("POST", "/api/scan", b); end = time.time() + 5
        while self.app.scan.on and time.time() < end: time.sleep(.01)
        return r

    def test_the_search_leaves_honeypots_alone(self):
        self.gw.settings[1]["honeypot"][0]["ip_address"] = "192.168.9.3"
        self.assertEqual(self.scan(net="192.168.9.0/29")[0], 200)
        self.assertNotIn("192.168.9.3", self.seen); self.assertEqual(len(self.seen), 5)
        d = self.js("GET", "/api/scan")[1]; self.assertEqual(d["skipped"], ["192.168.9.3"]); self.assertNotIn("ne-doit-jamais-sortir", str(d))

    def test_an_unreadable_honeypot_list_asks_first(self):
        self.gw.settings = []
        self.assertEqual(self.scan(net="192.168.9.0/29"), (409, {"error": "honeypot"})); self.assertEqual(self.seen, [])
        self.assertEqual(self.scan(net="192.168.9.0/29", force="oui")[0], 409)
        self.assertEqual(self.scan(net="192.168.9.0/29", force=True)[0], 200); self.assertEqual(len(self.seen), 6)

    def test_a_known_honeypot_stays_avoided_when_the_gateway_goes_silent(self):
        self.gw.settings[1]["honeypot"][0]["ip_address"] = "192.168.9.3"; self.scan(net="192.168.9.0/29")
        self.gw.settings = []; self.app.traps = (*self.app.traps[:1], -1e9, *self.app.traps[2:])
        self.assertEqual(self.scan(net="192.168.9.0/29")[0], 409); self.scan(net="192.168.9.0/29", force=True)
        self.assertNotIn("192.168.9.3", self.seen); self.assertEqual(len(self.seen), 5)

    def test_a_monitor_test_never_touches_a_honeypot(self):
        for t in ({"kind": "tcp", "target": "192.0.2.90", "port": 80}, {"kind": "http", "target": "http://192.0.2.90/"}):
            self.assertEqual(self.js("POST", "/api/test", {"src": "monitor", **t})[1], {"ok": False, "error": "honeypot"})

    def test_without_unifi_the_search_just_runs(self):
        self.app.update({"unifi": {"enabled": False}}); self.assertEqual(self.scan(net="192.168.9.0/29")[0], 200); self.assertEqual(len(self.seen), 6)

    def test_logging_check_changes_nothing_and_says_when_it_cannot_run(self):
        s, d = self.js("GET", "/api/logs"); self.assertEqual((s, d["error"]), (200, "")); self.assertTrue(d["list"]); self.assertIsInstance(d["n"], int)
        self.app.update({"unifi": {"enabled": False}})
        s, d = self.js("GET", "/api/logs"); self.assertEqual((s, d["list"], d["n"], bool(d["error"])), (200, [], 0, True))

    def _listed(self, ok=(), key=""):
        class Fake:
            st = {"feodo": {"rows": {"203.0.113.9": ["ip", "x", ""], "203.0.113.10": ["ip", "x", ""]}}, "drop4": {"rows": {"198.51.100.0/24": ["net", "x", ""]}},
                  "urlhaus": {"rows": {"mauvais.example": ["host", "x", 1], "203.0.113.50": ["ip", "x", 1]}}, "drop6": {"rows": {}}}
            on = staticmethod(lambda name: bool(key) or name not in ("urlhaus", "threatfox"))
        self.app.conf["intel"]["ok"] = list(ok)
        self.app.run["intel"] = ("", Fake(), threading.Event())
        self.addCleanup(self.app.run.pop, "intel", None)

    def test_known_lists_give_only_addresses_and_only_when_on(self):
        self.assertEqual(self.app.feeds(), {})
        self._listed(); self.assertEqual(self.app.feeds(), {"feodo": ["203.0.113.9", "203.0.113.10"], "drop4": ["198.51.100.0/24"]})
        self._listed(key="x"); self.assertEqual(self.app.feeds()["urlhaus"], ["203.0.113.50"])
        self.assertEqual(self.app.actions.feeds(), self.app.feeds())

    def test_an_address_judged_normal_is_never_blocked_by_a_list(self):
        self._listed(ok=["203.0.113.9", "198.51.100.7", "site.example"]); self.assertEqual(self.app.feeds(), {"feodo": ["203.0.113.10"]})

    def test_deny_view_and_its_error(self):
        self._listed()
        s, d = self.js("GET", "/api/deny"); self.assertEqual((s, d["error"], d["ips"], d["lists"], d["left"], d["on"]), (200, "", [], [], 0, True))
        self.app.update({"unifi": {"enabled": False}})
        s, d = self.js("GET", "/api/deny"); self.assertEqual((s, d["ips"], d["feeds"], bool(d["error"])), (200, [], [], True))

    def test_a_refused_write_key_is_named(self):
        real = self.gw.handle; self.gw.handle = lambda *a: (401, {})
        try:
            self.assertEqual(self.js("GET", "/api/logs")[1]["error"], "auth")
            self.app.conf["actions"]["key"] = "ancienne"; self.assertEqual(self.js("GET", "/api/logs")[1]["error"], "writekey")
        finally:
            self.gw.handle = real

    def test_vpn_clients_are_listed_without_their_secrets(self):
        self.assertEqual(self.js("GET", "/api/vpn"), (200, {"list": [], "on": {}, "error": ""}))
        self.gw.rest["networkconf"].append({"_id": "v1", "name": "Tunnel", "purpose": "vpn-client", "x_wireguard_private_key": "ne-doit-jamais-sortir"})
        s, d = self.js("GET", "/api/vpn"); self.assertEqual((s, d["list"]), (200, [{"id": "v1", "name": "Tunnel"}])); self.assertNotIn("ne-doit-jamais-sortir", str(d))
        self.app.update({"unifi": {"enabled": False}})
        s, d = self.js("GET", "/api/vpn"); self.assertEqual((s, d["list"], bool(d["error"])), (200, [], True))

    def test_the_actions_follow_a_replaced_country_file(self):
        class New:
            def get(self, ip): return "ZZ"
        self.app.geo = New(); self.assertEqual(self.app.actions.geo("203.0.113.1"), "ZZ")

    def plan(self, kind, args, **h): return self.js("POST", "/api/act/plan", {"kind": kind, "args": args}, **h)

    def test_reading_needs_no_code_and_leaks_nothing(self):
        s, d = self.js("GET", "/api/control"); self.assertEqual(s, 200)
        self.assertEqual([n["name"] for n in d["dhcp"]["nets"]], ["Maison", "Objets"])
        self.assertEqual({r["mac"] for r in d["dhcp"]["nets"][0]["rows"]}, {A, B})
        self.assertEqual([(r["port"], r["to"]) for r in d["ports"]], [("443", "192.0.2.10")])
        self.assertEqual(d["act"], {"enabled": True, "key": True, "own": True, "rights": "yes", "code": True, "left": 0, "pending": 0})
        raw = json.dumps(d)
        for x in (KEY, CODE, "cle-de-lecture", "ne-doit-jamais-sortir"): self.assertNotIn(x, raw)

    def test_the_address_plan_follows_a_saved_range_at_once(self):
        row = lambda: next(r for r in self.js("GET", "/api/control")[1]["dhcp"]["nets"][0]["rows"] if r["mac"] == A)
        self.assertIsNone(row()["plan"])
        r = {"name": "Serveurs", "from": "192.0.2.50", "to": "192.0.2.50", "types": ["server"]}
        self.assertEqual(self.js("POST", "/api/settings", {"plan": {"ranges": {"srv": r}}})[0], 200)
        self.app.update({"devices": {A: {"type": "server"}}}); self.assertEqual((row()["plan"]["st"], row()["plan"]["in"]), ("ok", "srv"))
        self.app.update({"devices": {A: {"type": "camera"}}}); self.assertEqual(row()["plan"]["st"], "ask")
        self.app.update({"plan": {"ok": {A: {"in": "srv"}}}}); self.assertEqual((row()["plan"]["st"], row()["plan"]["hand"]), ("ok", True))
        s, e = self.js("POST", "/api/settings", {"plan": {"ranges": {"two": r}}}); self.assertEqual((s, e["error"]), (400, "overlap"))
        self.assertEqual(self.gw.writes, [])

    def test_everything_that_writes_asks_for_the_code(self):
        for p in ("plan", "do", "undo"):
            self.assertEqual(self.js("POST", "/api/act/" + p, {"kind": "block", "args": {"mac": A}}), (403, {"error": "locked"}), p)
            self.assertEqual(self.js("POST", "/api/act/" + p, {}, Cookie="netstat_act=9999999999.a.b")[0], 403)
        self.assertEqual(self.gw.writes, [])

    def test_wrong_code_then_too_many(self):
        self.assertEqual(self.js("POST", "/api/act/unlock", {"code": "000000"}), (403, {"error": "code", "field": "code"}))
        for _ in range(12): s, c = self.unlock("000000")
        self.assertEqual((s, c), (429, "")); self.assertEqual(self.unlock()[0], 429)

    def test_a_reservation_then_its_undo(self):
        ck = self.cookie()
        self.assertGreater(self.js("GET", "/api/control", Cookie=ck)[1]["act"]["left"], 590)
        s, p = self.plan("dhcp.set", {"mac": A, "ip": "192.0.2.60"}, Cookie=ck); self.assertEqual(s, 200, p)
        self.assertEqual(self.gw.writes, [])
        s, e = self.js("POST", "/api/act/do", {"token": p["token"], "word": p.get("strong") or ""}, Cookie=ck); self.assertEqual((s, e["state"]), (200, "ok"), e)
        self.assertEqual(self.gw.user(A)["fixed_ip"], "192.0.2.60")
        d = self.js("GET", "/api/control")[1]                    # relu aussitôt, sans attendre le délai du cache
        self.assertEqual([r["fixed"] for r in d["dhcp"]["nets"][0]["rows"] if r["mac"] == A and r["fixed"]], ["192.0.2.60"])
        self.assertEqual(d["log"][0]["id"], e["id"])
        s, p = self.js("POST", "/api/act/undo", {"id": e["id"]}, Cookie=ck); self.assertEqual(s, 200, p)
        self.assertEqual(self.js("POST", "/api/act/do", {"token": p["token"], "word": ""}, Cookie=ck)[1]["state"], "ok")
        self.assertFalse(self.gw.user(A).get("use_fixedip"))

    def test_a_refusal_says_why(self):
        ck = self.cookie()
        self.assertEqual(self.plan("dhcp.set", {"mac": A, "ip": "10.0.0.1"}, Cookie=ck), (409, {"error": "net", "field": "ip"}))
        self.assertEqual(self.plan("reboot", {}, Cookie=ck)[0], 409)
        self.assertEqual(self.js("POST", "/api/act/do", {"token": "x"}, Cookie=ck)[0], 409)
        for b in ({"kind": 3, "args": {}}, {"kind": "block", "args": 3}): self.assertEqual(self.js("POST", "/api/act/plan", b, Cookie=ck)[0], 400)

    def test_locking_again(self):
        ck = self.cookie(); self.assertEqual(self.js("POST", "/api/act/lock", {}, Cookie=ck)[0], 200)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 403)

    def test_another_site_cannot_act(self):
        ck = self.cookie()
        self.assertEqual(self.js("POST", "/api/act/plan", {"kind": "block", "args": {"mac": A}}, Cookie=ck, Origin="http://ailleurs.example")[0], 403)
        self.assertEqual(self.js("POST", "/api/act/plan", {"kind": "block", "args": {"mac": A}}, Cookie=ck, X_NetStat="")[0], 403)

    def test_protected_settings_need_the_code(self):
        for patch in ({"actions": {"key": "autre"}}, {"actions": {"enabled": False}}):
            self.assertEqual(self.js("POST", "/api/settings", patch), (403, {"error": "locked"}))
        self.assertEqual(self.js("POST", "/api/act/code", {"code": "abcdef"}), (403, {"error": "locked"}))
        ck = self.cookie()
        self.assertEqual(self.js("POST", "/api/act/code", {"code": "abcdef"}, Cookie=ck)[0], 200)
        self.assertEqual(self.unlock()[0], 403); self.assertEqual(self.unlock("abcdef")[0], 200)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 403)            # l'ancien déverrouillage ne vaut plus
        self.assertEqual(self.js("POST", "/api/settings", {"refresh": {"ui": 2}})[0], 200)

    def test_the_code_itself_never_goes_through_settings(self):
        ck = self.cookie()
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"code": "abcdef"}}, Cookie=ck)[0], 400)
        c = self.js("GET", "/api/settings")[1]["conf"]["actions"]; self.assertEqual(c, {"enabled": True, "key": True, "code": True})

    def test_forgetting_works_without_the_code(self):
        self.assertEqual(self.js("POST", "/api/act/forget", {})[0], 200)
        self.assertEqual(self.js("GET", "/api/control")[1]["act"], {"enabled": False, "key": False, "own": False, "rights": "unknown", "code": False, "left": 0, "pending": 0})

    def test_forgetting_the_code_is_not_a_way_around_it(self):
        """Sans le code, on peut l'oublier, mais pas s'en choisir un autre pour écrire avec la clé déjà enregistrée."""
        self.assertEqual(self.js("POST", "/api/act/forget", {})[0], 200)
        r, _ = self.req("POST", "/api/act/code", {"code": "abcdef"}); ck = r.getheader("Set-Cookie").split(";")[0]
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"enabled": True}}, Cookie=ck)[0], 200)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck), (409, {"error": "off"}))
        self.js("POST", "/api/settings", {"unifi": {"enabled": True}}, Cookie=ck); self.js("POST", "/api/settings", {"unifi": {"key": ""}}, Cookie=ck)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 409)
        self.assertEqual(self.js("POST", "/api/settings", {"unifi": {"key": "cle-de-lecture"}}, Cookie=ck)[0], 200)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 200)

    def test_a_port_that_closes_by_itself(self):
        ck = self.cookie()
        a = {"name": "Essai", "proto": "tcp", "port": "8123", "to": "192.0.2.50", "to_port": "8123", "source": "198.51.100.7", "wan": "wan", "minutes": 5}
        s, p = self.plan("port.open", a, Cookie=ck); self.assertEqual(s, 200, p)
        self.assertEqual(self.js("POST", "/api/act/do", {"token": p["token"], "word": p.get("strong") or ""}, Cookie=ck)[1]["state"], "ok")
        d = self.js("GET", "/api/control")[1]; r = next(r for r in d["ports"] if r["port"] == "8123")
        self.assertGreater(r["until"], time.time()); self.assertEqual(d["act"]["pending"], 1)
        self.assertEqual(self.js("POST", "/api/act/forget", {}), (409, {"error": "pending"}))
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"enabled": False}}, Cookie=ck), (409, {"error": "pending"}))
        self.app.actions.clock = lambda: time.time() + 400; self.app.actions.tick()
        self.assertFalse(any(x["dst_port"] == "8123" and x["enabled"] for x in self.gw.rest["portforward"]))

    def test_the_closer_runs_by_itself(self):
        n = []; self.app.actions.tick = lambda: n.append(1); self.app.every = .01
        for _ in range(300):
            if n: break
            time.sleep(.01)
        self.assertTrue(n)

    def test_gateway_down(self):
        ck = self.cookie(); self.app.conf.update({"unifi": {"url": "http://127.0.0.1:9", "key": "lecture"}, "actions": {"key": KEY, "enabled": True}}); self.app.reload()
        s, d = self.js("GET", "/api/control"); self.assertEqual((s, d["dhcp"], d["ports"]), (200, None, None)); self.assertTrue(d["error"])
        s, d = self.plan("block", {"mac": A}, Cookie=ck); self.assertEqual((s, d["error"]), (502, "unreachable"), d)

    def fail(self, *paths, times=99):
        """La passerelle répond 500 sur ces chemins, `times` fois chacun."""
        left, ok = {p: times for p in paths}, self.gw.handle
        def handle(method, path, body=None):
            p = next((p for p in left if path.endswith(p)), None)
            if p and left[p]:
                left[p] -= 1
                return 500, {}
            return ok(method, path, body)
        self.url = serve(handle); self.app.pause = 0
        self.app.conf.update({"unifi": {"url": self.url, "key": KEY}}); self.app.reload()

    def test_a_passing_500_is_not_shown(self):
        self.fail("rest/portforward", "stat/sta", times=1)
        d = self.js("GET", "/api/control")[1]
        self.assertEqual((d["error"], len(d["ports"]), bool(d["dhcp"])), ("", 1, True))

    def test_one_table_down_leaves_the_other(self):
        self.fail("rest/portforward")
        d = self.js("GET", "/api/control")[1]
        self.assertEqual((d["ports"], bool(d["dhcp"])), (None, True)); self.assertEqual(d["error"], "http:500")

    def test_unreadable_address_groups_do_not_hide_the_ports(self):
        self.gw.rest["portforward"][0].update({"src_limiting_enabled": True, "src_limiting_type": "firewall_group", "src_firewall_group_id": "g1"})
        self.fail("rest/firewallgroup")
        d = self.js("GET", "/api/control")[1]
        self.assertEqual((d["error"], [r["source"] for r in d["ports"]]), ("", ["?"]))

    def test_a_failure_keeps_the_last_good_tables_for_a_while(self):
        self.js("GET", "/api/control"); self.app.pause = 0
        src = self.app.source("unifi")
        def down(*a): raise HttpError(500)
        src._get = down; self.app.tables = (*self.app.tables[:1], self.app.tables[1] - 60, *self.app.tables[2:])
        d = self.js("GET", "/api/control")[1]
        self.assertEqual((d["error"], len(d["ports"]), bool(d["dhcp"])), ("", 1, True))
        self.app.tables = (*self.app.tables[:1], self.app.tables[1] - 60, *self.app.tables[2:-1], {k: (t - 600, v) for k, (t, v) in self.app.tables[-1].items()})
        d = self.js("GET", "/api/control")[1]
        self.assertEqual((d["error"], d["ports"], d["dhcp"]), ("http:500", None, None))

    def test_one_key_is_enough(self):
        """La clé de lecture sert aussi à écrire ; une clé à part, si elle existe, passe avant."""
        ck = self.cookie()
        self.assertEqual(self.app._gate().client.headers["X-API-KEY"], KEY)
        self.app.conf.update({"actions": {"key": None, "enabled": True}})
        self.assertEqual(self.app._gate().client.headers["X-API-KEY"], "cle-de-lecture")
        a = self.js("GET", "/api/control")[1]["act"]; self.assertEqual((a["key"], a["own"], a["enabled"]), (True, False, True))
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 200)

    def test_rights_of_the_key(self):
        """« yes », « no » ou « unknown » : jamais deviné, jamais déduit d'une écriture d'essai."""
        for row, want in (({"is_super": True}, "yes"), ({"role": "admin"}, "yes"), ({"role": "readonly"}, "no"), ({"role": "autre"}, "unknown"), ({"is_super": "oui"}, "unknown"), (None, "unknown")):
            self.gw.me = row; self.app.tables = self.app.rights = None
            self.assertEqual(self.js("GET", "/api/control")[1]["act"]["rights"], want, row)
        self.assertEqual(self.gw.writes, [])

    def test_a_promised_close_keeps_its_key(self):
        ck = self.cookie(); self.app.conf.update({"actions": {"key": None, "enabled": True}})
        a = {"name": "Essai", "proto": "tcp", "port": "8123", "to": "192.0.2.50", "to_port": "8123", "source": "198.51.100.7", "wan": "wan", "minutes": 5}
        p = self.plan("port.open", a, Cookie=ck)[1]
        self.assertEqual(self.js("POST", "/api/act/do", {"token": p["token"], "word": p.get("strong") or ""}, Cookie=ck)[1]["state"], "ok")
        self.assertEqual(self.js("POST", "/api/settings", {"unifi": {"key": None}}, Cookie=ck), (409, {"error": "pending"}))


class Off(Control):
    """Rien n'est réglé : tout se lit, rien ne s'écrit, et le premier code se choisit librement."""
    on = False
    for _n in [n for n in dir(Control) if n.startswith("test_")]: locals()[_n] = None

    def test_first_code(self):
        d = self.js("GET", "/api/control")[1]
        self.assertEqual(d["act"], {"enabled": False, "key": True, "own": False, "rights": "yes", "code": False, "left": 0, "pending": 0}); self.assertEqual(len(d["ports"]), 1)
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"enabled": True}}), (403, {"error": "locked"}))
        self.assertEqual(self.js("POST", "/api/act/code", {"code": "12"})[0], 400)
        r, _ = self.req("POST", "/api/act/code", {"code": CODE}); self.assertEqual(r.status, 200)
        ck = r.getheader("Set-Cookie").split(";")[0]             # le premier code déverrouille, pour poursuivre les réglages
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck), (409, {"error": "off"}))
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"enabled": True}}, Cookie=ck)[0], 200)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 200)

    def test_no_gateway(self):
        self.app.conf.update({"unifi": {"enabled": False}}); self.app.reload()
        d = self.js("GET", "/api/control")[1]; self.assertEqual((d["dhcp"], d["error"]), (None, "off"))


if __name__ == "__main__":
    unittest.main()
