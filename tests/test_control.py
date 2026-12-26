"""Actions UniFi vues du navigateur : verrou, réglages protégés, aperçu puis écriture, sur une passerelle inventée servie en HTTP."""
import json, os, time, unittest
from app.config import Config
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

    def plan(self, kind, args, **h): return self.js("POST", "/api/act/plan", {"kind": kind, "args": args}, **h)

    def test_reading_needs_no_code_and_leaks_nothing(self):
        s, d = self.js("GET", "/api/control"); self.assertEqual(s, 200)
        self.assertEqual([n["name"] for n in d["dhcp"]["nets"]], ["Maison", "Objets"])
        self.assertEqual({r["mac"] for r in d["dhcp"]["nets"][0]["rows"]}, {A, B})
        self.assertEqual([(r["port"], r["to"]) for r in d["ports"]], [("443", "192.0.2.10")])
        self.assertEqual(d["act"], {"enabled": True, "key": True, "code": True, "left": 0, "pending": 0})
        raw = json.dumps(d)
        for x in (KEY, CODE, "cle-de-lecture", "ne-doit-jamais-sortir"): self.assertNotIn(x, raw)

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
        self.assertEqual(self.js("GET", "/api/control")[1]["act"], {"enabled": False, "key": False, "code": False, "left": 0, "pending": 0})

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


class Off(Control):
    """Rien n'est réglé : tout se lit, rien ne s'écrit, et le premier code se choisit librement."""
    on = False
    for _n in [n for n in dir(Control) if n.startswith("test_")]: locals()[_n] = None

    def test_first_code(self):
        d = self.js("GET", "/api/control")[1]
        self.assertEqual(d["act"], {"enabled": False, "key": False, "code": False, "left": 0, "pending": 0}); self.assertEqual(len(d["ports"]), 1)
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"enabled": True}}), (403, {"error": "locked"}))
        self.assertEqual(self.js("POST", "/api/act/code", {"code": "12"})[0], 400)
        r, _ = self.req("POST", "/api/act/code", {"code": CODE}); self.assertEqual(r.status, 200)
        ck = r.getheader("Set-Cookie").split(";")[0]             # le premier code déverrouille, pour poursuivre les réglages
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck), (409, {"error": "off"}))
        self.assertEqual(self.js("POST", "/api/settings", {"actions": {"key": KEY, "enabled": True}}, Cookie=ck)[0], 200)
        self.assertEqual(self.plan("block", {"mac": A}, Cookie=ck)[0], 200)

    def test_no_gateway(self):
        self.app.conf.update({"unifi": {"enabled": False}}); self.app.reload()
        d = self.js("GET", "/api/control")[1]; self.assertEqual((d["dhcp"], d["error"]), (None, "off"))


if __name__ == "__main__":
    unittest.main()
