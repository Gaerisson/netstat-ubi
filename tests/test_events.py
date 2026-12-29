import json, time, unittest
from app.parse import event, incoming
from tests.test_server import Web

NOW = 1_790_000_000.0
LINE = '<45>Dec 26 01:48:32 GW GW [LAN_WAN-A-1] DESCR="R" IN=br0 OUT=eth6 SRC=192.168.9.2 DST=1.1.1.1 PROTO=TCP SPT=5 DPT=443'


class Event(unittest.TestCase):
    def test_plain_names(self):
        self.assertEqual(event({"src": "192.168.9.2", "dst": "1.1.1.1", "port": 443, "proto": "tcp", "action": "block", "rule": "Règle"}, NOW),
                         {"t": int(NOW * 1000), "r": int(NOW * 1000), "s": "out", "b": 1, "src": "192.168.9.2", "sp": None, "dst": "1.1.1.1",
                          "p": 443, "pr": "TCP", "rule": "Règle", "z": "API", "redir": 0, "w": ""})

    def test_names_used_by_other_tools(self):
        for o in ({"source": {"ip": "8.8.8.8", "port": 5}, "destination": {"ip": "192.168.9.2", "port": "22"}, "network": {"transport": "udp"}, "event": {"action": "denied"}},
                  {"src_ip": "8.8.8.8", "src_port": 5, "dest_ip": "192.168.9.2", "dest_port": 22, "proto": "UDP", "action": "drop"},
                  {"id.orig_h": "8.8.8.8", "id.orig_p": 5, "id.resp_h": "192.168.9.2", "id.resp_p": 22, "proto": "udp", "blocked": True},
                  {"SrcIP": "8.8.8.8", "SrcPort": 5, "DstIP": "192.168.9.2", "DstPort": 22, "Protocol": "Udp", "Action": "Rejected"}):
            with self.subTest(o=o):
                e = event(o, NOW)
                self.assertEqual((e["s"], e["b"], e["src"], e["sp"], e["dst"], e["p"], e["pr"]), ("in", 1, "8.8.8.8", 5, "192.168.9.2", 22, "UDP"))

    def test_direction(self):
        way = lambda a, b, **k: event({"src": a, "dst": b, **k}, NOW)["s"]
        self.assertEqual([way("192.168.9.2", "192.168.9.3"), way("8.8.8.8", "1.1.1.1"), way("8.8.8.8", "1.1.1.1", direction="outbound"), way("8.8.8.8", "1.1.1.1", direction="?")],
                         ["lan", "in", "out", "in"])

    def test_time_is_kept_when_close_and_replaced_when_far(self):
        t = lambda v: event({"src": "192.168.9.2", "dst": "1.1.1.1", "time": v}, NOW)["t"]
        iso = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(NOW - 60))
        self.assertEqual([t(NOW - 60), t((NOW - 60) * 1000), t(iso), t(iso.replace("+00:00", "Z"))], [int(NOW - 60) * 1000] * 4)
        self.assertEqual([t(NOW - 9000), t(NOW + 9000), t("hier"), t(float("nan")), t(True), t(1e300)], [int(NOW * 1000)] * 6)

    def test_refused(self):
        for o in ({}, {"src": "192.168.9.2"}, {"src": "x", "dst": "1.1.1.1"}, {"src": 5, "dst": 6}, {"src": ["1.1.1.1"], "dst": "1.1.1.1"}, [], "x", None, 4):
            with self.subTest(o=o): self.assertIsNone(event(o, NOW))

    def test_odd_values_do_not_break(self):
        e = event({"src": "192.168.9.2", "dst": "1.1.1.1", "port": -4, "sport": 1e9, "proto": {"a": 1}, "rule": "x" * 900, "action": ["block"]}, NOW)
        self.assertEqual((e["p"], e["sp"], e["pr"], len(e["rule"]), e["b"]), (None, None, "", 120, 0))

    def test_intrusion_alert(self):
        o = {"event_type": "alert", "src_ip": "8.8.8.8", "dest_ip": "192.168.9.2", "dest_port": 80, "alert": {"signature": "Exemple", "action": "blocked"}}
        self.assertEqual(event(o, NOW), {"k": "ips", "src": "8.8.8.8", "dst": "192.168.9.2", "p": 80, "b": 1, "name": "Exemple"})


class Incoming(unittest.TestCase):
    ONE = {"src": "192.168.9.2", "dst": "1.1.1.1"}

    def count(self, raw):
        ok, bad = incoming(raw if isinstance(raw, bytes) else raw.encode(), NOW)
        return len(ok), bad

    def test_shapes(self):
        j = json.dumps(self.ONE)
        self.assertEqual([self.count(x) for x in (j, f"[{j},{j}]", f"{j}\n{j}\n\n", json.dumps({"events": [self.ONE]}), LINE, LINE + "\n" + j, json.dumps({"message": LINE}))],
                         [(1, 0), (2, 0), (2, 0), (1, 0), (1, 0), (2, 0), (1, 0)])

    def test_bad_entries_are_counted(self):
        self.assertEqual([self.count(x) for x in (b"", b"\xff\xfe", b"{", "[" * 90000, "[1, {}, " + json.dumps(self.ONE) + "]")], [(0, 0), (0, 1), (0, 1), (0, 1), (1, 2)])


class Api(Web):
    def key(self):
        s, d = self.js("POST", "/api/events/key", {"on": True}, Cookie=self.cookie)
        self.assertEqual(s, 200); return d["token"]

    def setUp(self):
        super().setUp()
        r, _ = self.req("POST", "/api/login", {"password": "mot de passe de test"})
        self.cookie = r.getheader("Set-Cookie").split(";")[0]

    def send(self, body, tok, **h):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("POST", "/api/events", body, {**({"Authorization": "Bearer " + tok} if tok else {}), **h})
        r = c.getresponse(); d = json.loads(r.read()); c.close()
        return r.status, d

    def test_events_reach_the_store(self):
        tok = self.key()
        self.assertEqual(self.send(json.dumps([{"src": "192.168.9.2", "dst": "1.1.1.1", "action": "block"}, {}]), tok), (200, {"accepted": 1, "refused": 1, "lost": 0}))
        end = time.time() + 5
        while time.time() < end and not [e for e in self.app.store.snapshot(50)[1] if e.get("z") == "API"]: time.sleep(.05)
        self.assertEqual([(e["dst"], e["b"]) for e in self.app.store.snapshot(50)[1] if e.get("z") == "API"], [("1.1.1.1", 1)])
        self.assertEqual(self.app.status()["events"], {"n": 1, "refused": 1, "last": self.app.status()["events"]["last"]})

    def test_token_is_required_and_never_shown_again(self):
        self.assertEqual(self.send("{}", "x")[0], 401)
        tok = self.key()
        self.assertEqual([self.send("{}", t)[0] for t in ("", "x", tok[:-1], "é")][:3], [401] * 3)
        s, d = self.js("GET", "/api/conf", Cookie=self.cookie)
        with open(self.app.conf.path, encoding="utf8") as f: saved = f.read()
        self.assertNotIn(tok, json.dumps(d)); self.assertNotIn(tok, saved)
        new = self.key(); self.assertEqual((self.send("{}", tok)[0], self.send("{}", new)[0]), (401, 400))
        self.assertEqual(self.js("POST", "/api/events/key", {"on": False}, Cookie=self.cookie), (200, {"ok": True}))
        self.assertEqual(self.send("{}", new)[0], 401)

    def test_only_a_signed_in_page_makes_a_token(self):
        self.assertEqual(self.js("POST", "/api/events/key", {"on": True})[0], 401)
        self.assertEqual(self.js("POST", "/api/events/key", {"on": 1}, Cookie=self.cookie)[0], 400)

    def test_too_big(self):
        self.assertEqual(self.send("x" * (1 << 20 | 1), self.key())[0], 413)

    def test_full_queue_says_so(self):
        import queue
        tok = self.key(); self.app.syslog.q = queue.Queue(1); self.app.syslog.q.put((0, b"")); self.app.syslog.drain = lambda *a: time.sleep(.2)
        self.assertEqual(self.send(json.dumps({"src": "192.168.9.2", "dst": "1.1.1.1"}), tok), (429, {"error": "busy", "accepted": 0, "refused": 0, "lost": 1}))

    def test_settings_cannot_choose_the_token(self):
        self.assertEqual(self.js("POST", "/api/settings", {"events": {"key": "a" * 64}}, Cookie=self.cookie)[0], 400)
        self.assertEqual(self.app.conf["events"]["key"], "")
