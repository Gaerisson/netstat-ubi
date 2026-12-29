import json, socket, ssl, threading, time, unittest
from app.modules import mqtt
from app.modules.mqtt import CONFIG, STATE, STATUS, Bridge, Link, probe, slug
from app.net import CertChanged, Motif, code
from demo.broker import Broker
from tests import certs

ACCOUNT = {"user": "netstat", "password": "p4ss-courtier"}


def conf(b, **k): return {"host": "127.0.0.1", "port": b.port, "tls": False, "user": "", "password": "", **k}


def until(f, wait=5):
    end = time.time() + wait
    while time.time() < end:
        if (x := f()): return x
        time.sleep(.01)
    raise AssertionError("jamais arrivé")


class Base(unittest.TestCase):
    def broker(self, **k):
        b = Broker(**k)
        self.addCleanup(b.close)
        return b


class Links(Base):
    def test_it_connects_with_the_account_and_a_last_will(self):
        b = self.broker(user="netstat", password="p4ss-courtier")
        l = Link(conf(b, **ACCOUNT), "netstat-ubi-1", will=STATUS)
        l.open(); l.close()
        until(lambda: b.ends)
        c = b.connects[0]
        self.assertEqual((c["name"], c["level"], c["client"], c["user"], c["password"], c["will"]), (b"MQTT", 4, "netstat-ubi-1", "netstat", "p4ss-courtier", (STATUS, b"offline")))
        self.assertEqual(c["flags"] & 0x3f, 0x26)  # session neuve, dernier message retenu, QoS 0
        self.assertEqual((b.ends, b.seen), (["clean"], []))

    def test_no_account_sends_no_user_nor_password(self):
        b = self.broker(); l = Link(conf(b), "x"); l.open(); l.close()
        self.assertEqual((b.connects[0]["user"], b.connects[0]["password"], b.connects[0]["will"]), (None, None, None))

    def test_a_user_without_a_password_is_sent_alone(self):
        b = self.broker(); l = Link(conf(b, user="u"), "x"); l.open(); l.close()
        self.assertEqual((b.connects[0]["user"], b.connects[0]["password"]), ("u", None))

    def test_a_refused_account_is_an_account_problem(self):
        for n in (4, 5):
            with self.assertRaises(Motif) as e: Link(conf(self.broker(refuse=n)), "x").open()
            self.assertEqual(code(e.exception), "auth")

    def test_another_refusal_is_not_an_account_problem(self):
        with self.assertRaises(Exception) as e: Link(conf(self.broker(refuse=3)), "x").open()
        self.assertEqual(code(e.exception), "unreachable")

    def test_an_answer_cut_in_pieces_is_still_read(self):
        l = Link(conf(self.broker(slow=True)), "x"); l.open(); l.close()

    def test_a_server_that_does_not_speak_mqtt_is_refused(self):
        s = socket.create_server(("127.0.0.1", 0)); self.addCleanup(s.close)
        def web():
            c, _ = s.accept()
            c.recv(99); c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"); c.close()
        threading.Thread(target=web, daemon=True).start()
        with self.assertRaises(Exception) as e: Link({"host": "127.0.0.1", "port": s.getsockname()[1], "tls": False, "user": "", "password": ""}, "x").open()
        self.assertEqual(code(e.exception), "parse")

    def test_nobody_there_is_unreachable(self):
        s = socket.create_server(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
        with self.assertRaises(Exception) as e: probe({"host": "127.0.0.1", "port": p, "tls": False, "user": "", "password": ""})
        self.assertEqual(code(e.exception), "unreachable")

    def test_a_long_accented_message_arrives_whole(self):
        b = self.broker(); l = Link(conf(b), "x"); l.open()
        big = ("é" * 9000).encode()
        l.publish("a/b", big, retain=True); l.publish("a/c", b"1"); l.close()
        until(lambda: len(b.seen) == 2)
        self.assertEqual(b.seen, [("a/b", big, True), ("a/c", b"1", False)])

    def test_it_reads_the_messages_it_subscribed_to(self):
        b = self.broker(); l = Link(conf(b), "x"); l.open(); l.subscribe("homeassistant/status")
        until(lambda: b.subs)
        b.send("homeassistant/status", b"online"); b.send("other", b"x" * 300)
        got = []
        until(lambda: (got.extend(l.read(.1)), len(got) == 2)[1])
        self.assertEqual(got, [("homeassistant/status", b"online"), ("other", b"x" * 300)])
        self.assertEqual(l.read(.01), [])
        l.close()

    def test_a_cut_link_is_noticed(self):
        b = self.broker(); l = Link(conf(b), "x"); l.open(); self.addCleanup(l.drop); b.cut()
        with self.assertRaises(OSError):
            for _ in range(50): l.read(.05)

    def test_it_pings_and_a_silent_broker_is_given_up(self):
        b = self.broker(); l = Link(conf(b), "x", keep=.2); l.open(); self.addCleanup(l.drop)
        end = time.time() + .7
        while time.time() < end: l.read(.02)
        self.assertGreaterEqual(b.pings, 3)
        # Plus de ping, puis lire les réponses encore en route : l'une d'elles rajeunirait la liaison.
        l.keep = 60
        for _ in range(5): l.read(.05)
        l.heard -= 1000
        with self.assertRaises(OSError): l.read(.001)

    def test_the_probe_leaves_nothing_behind(self):
        b = self.broker(); probe(conf(b)); until(lambda: b.ends)
        self.assertEqual((b.seen, b.ends, b.connects[0]["will"]), ([], ["clean"], None))


@unittest.skipUnless(certs.READY, "openssl absent")
class Tls(Base):
    def tls(self, which=certs.VALID):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(certs.chain(which))
        return self.broker(tls=c)

    def test_the_first_certificate_is_kept_and_another_is_refused(self):
        b, pins = self.tls(), []
        l = Link(conf(b, tls=True), "x", on_pin=pins.append); l.open(); l.close()
        self.assertRegex(pins[0], "^[0-9a-f]{64}$")
        l = Link(conf(b, tls=True), "x", pin=pins[0], on_pin=pins.append); l.open(); l.close()
        self.assertEqual(len(pins), 1)
        n = len(b.connects)
        for old in ("0" * 64, "ca"):
            with self.assertRaises((CertChanged, ssl.SSLCertVerificationError)) as e: Link(conf(b, tls=True, **ACCOUNT), "x", pin=old).open()
            self.assertEqual(code(e.exception), "cert")
        self.assertEqual(len(b.connects), n)  # le compte n'est pas parti


class Bridges(Base):
    def setUp(self):
        self.state, self.devs, self.lang = {"score": 87, "internet": "ON"}, {}, "fr"
        self.runs = []

    def tearDown(self):
        for b, stop, t in self.runs: stop.set()
        for b, stop, t in self.runs: t.join(5)

    def bridge(self, b, turn=None, **k):
        br = Bridge(conf(b, **k), lambda: dict(self.state), lambda: dict(self.devs), lambda: self.lang, turn or threading.Lock(), period=30)
        br.pause = .02
        stop = threading.Event()
        t = threading.Thread(target=br.loop, args=(stop,), daemon=True); t.start()
        self.runs.append((br, stop, t))
        return br, stop, t

    def config(self, b): return json.loads(until(lambda: b.retained.get(CONFIG)))

    def test_the_device_and_its_entities_are_announced(self):
        b = self.broker(); self.bridge(b)
        d = self.config(b); until(lambda: STATE in b.retained)
        self.assertEqual((d["device"]["name"], d["device"]["identifiers"], d["availability_topic"]), ("NetStat Ubi", ["netstat_ubi"], STATUS))
        self.assertTrue(d["device"]["sw_version"] and d["origin"]["name"])
        c = d["components"]
        self.assertLessEqual({"score", "problems", "threats", "devices", "down", "up", "latency", "wan", "dns", "dns_blocked", "last", "version",
                              "internet", "serious", "malware", "firewall", "new_device", "threat", "outage"}, set(c))
        self.assertEqual([c[k]["platform"] for k in ("score", "internet", "outage")], ["sensor", "binary_sensor", "event"])
        ids = [x["unique_id"] for x in c.values()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(c["score"]["default_entity_id"], "sensor.netstat_ubi_score")
        self.assertEqual((c["down"]["device_class"], c["down"]["unit_of_measurement"]), ("data_rate", "Mbit/s"))
        self.assertFalse([k for x in c.values() for k in x if "command" in k])  # lecture seule
        self.assertEqual((json.loads(b.retained[STATE]), b.retained[STATUS]), (self.state, b"online"))
        self.assertEqual(b.subs, ["homeassistant/status"])

    def test_names_follow_the_language_but_ids_do_not(self):
        b = self.broker(); br, *_ = self.bridge(b); fr = self.config(b)["components"]
        self.lang = "en"; br.nudge()
        until(lambda: json.loads(b.retained[CONFIG])["components"]["score"]["name"] != fr["score"]["name"])
        en = self.config(b)["components"]
        self.assertEqual({k: (v["unique_id"], v["default_entity_id"]) for k, v in fr.items()}, {k: (v["unique_id"], v["default_entity_id"]) for k, v in en.items()})

    def test_a_home_assistant_restart_gets_everything_again(self):
        b = self.broker(); self.bridge(b); until(lambda: b.subs and STATE in b.retained)
        n = len(b.seen); b.send("homeassistant/status", b"offline"); time.sleep(.1); self.assertEqual(len(b.seen), n)
        b.send("homeassistant/status", b"online")
        until(lambda: {CONFIG, STATE, STATUS} <= {t for t, *_ in b.seen[n:]})
        self.assertEqual(b.seen[n][0], CONFIG)

    def test_a_nudge_sends_the_state_without_repeating_the_discovery(self):
        b = self.broker(); br, *_ = self.bridge(b); until(lambda: STATE in b.retained)
        n = len(b.seen); self.state["score"] = 40; br.nudge()
        until(lambda: json.loads(b.retained[STATE])["score"] == 40)
        self.assertEqual([t for t, *_ in b.seen[n:]], [STATE])

    def test_an_event_is_sent_once_and_never_retained(self):
        b = self.broker(); br, *_ = self.bridge(b); until(lambda: STATE in b.retained)
        br.event("threat", "scan", message="Balayage", device="Télé")
        t, p, r = until(lambda: [x for x in b.seen if "/event/" in x[0]])[0]
        self.assertEqual((t, json.loads(p), r), ("netstat_ubi/event/threat", {"event_type": "scan", "message": "Balayage", "device": "Télé"}, False))
        c = self.config(b)["components"]["threat"]
        self.assertEqual(c["state_topic"], t); self.assertIn("scan", c["event_types"])

    def test_an_undeclared_event_is_dropped(self):
        b = self.broker(); br, *_ = self.bridge(b)
        br.event("threat", "risky"); br.event("nope", "x")
        self.assertFalse(br.waiting)

    def test_events_wait_for_the_broker_but_not_forever(self):
        br = Bridge({"host": "127.0.0.1", "port": 1, "tls": False, "user": "", "password": ""}, dict, dict, lambda: "fr", threading.Lock())
        for _ in range(60): br.event("outage", "down")
        self.assertEqual(len(br.waiting), 50)
        b = self.broker(); br.c = conf(b)
        br.waiting = type(br.waiting)([(time.time() - 700, *br.waiting[0][1:]), br.waiting[1]], 50)
        stop = threading.Event(); t = threading.Thread(target=br.loop, args=(stop,), daemon=True); t.start(); self.runs.append((br, stop, t))
        until(lambda: not br.waiting); until(lambda: STATE in b.retained); time.sleep(.05)
        self.assertEqual(len([x for x in b.seen if "/event/" in x[0]]), 1)

    def test_it_comes_back_after_a_cut_and_the_will_said_offline(self):
        b = self.broker(); br, *_ = self.bridge(b); until(lambda: STATE in b.retained)
        br.retry.failed = lambda x: .01
        b.cut(); until(lambda: len(b.connects) == 2)
        until(lambda: b.retained.get(STATUS) == b"online")
        self.assertIn((STATUS, b"offline", True), b.seen)

    def test_stopping_says_offline_and_keeps_the_entities(self):
        b = self.broker(); br, stop, t = self.bridge(b); until(lambda: STATE in b.retained)
        stop.set(); t.join(5); until(lambda: b.ends)
        self.assertEqual((b.retained[STATUS], b.ends), (b"offline", ["clean"])); self.assertIn(CONFIG, b.retained)

    def test_turning_it_off_removes_everything(self):
        self.devs = {"tel": ("Téléphone", True)}
        b = self.broker(); br, stop, t = self.bridge(b); until(lambda: "netstat_ubi/device/tel" in b.retained)
        br.retire = True; stop.set(); t.join(5); until(lambda: b.ends)
        self.assertEqual((b.retained, b.ends), ({}, ["clean"]))

    def test_turning_it_off_while_away_tries_once(self):
        b = self.broker(); b.retained[CONFIG] = b"{}"
        br = Bridge(conf(b), dict, dict, lambda: "fr", threading.Lock()); br.retire = True
        stop = threading.Event(); stop.set(); br.loop(stop); until(lambda: b.ends)
        self.assertEqual((b.retained, len(b.connects)), ({}, 1))
        b.close(); time.sleep(.05); br.loop(stop)  # courtier absent : aucun bruit

    def test_a_second_bridge_waits_for_the_first_to_leave(self):
        turn = threading.Lock(); a, b = self.broker(), self.broker()
        _, stop, _ = self.bridge(a, turn); until(lambda: STATE in a.retained)
        self.bridge(b, turn); time.sleep(.1); self.assertEqual(b.connects, [])
        stop.set(); until(lambda: STATE in b.retained)

    def test_presence_appears_changes_after_a_while_and_goes_away(self):
        self.devs = {"tel": ("Téléphone", True), "tv": ("Télé", None)}
        b = self.broker(); br, *_ = self.bridge(b); topic = "netstat_ubi/device/tel"
        until(lambda: b.retained.get(topic) == b"home")
        c = self.config(b)["components"]["device_tel"]
        self.assertEqual((c["platform"], c["name"], c["source_type"], c["state_topic"]), ("device_tracker", "Téléphone", "router", topic))
        self.assertNotIn("netstat_ubi/device/tv", b.retained)  # sans mesure, rien n'est inventé
        n = len(b.seen); self.devs["tel"] = ("Téléphone", False); br.nudge(); until(lambda: len(b.seen) > n)
        self.assertEqual(b.retained[topic], b"home")
        n = len(b.seen); b.send("homeassistant/status", b"online"); until(lambda: topic in [t for t, *_ in b.seen[n:]])
        self.assertEqual(b.retained[topic], b"home")  # un redémarrage de Home Assistant ne raccourcit pas l'attente
        br.away["tel"] -= 200; br.nudge(); until(lambda: b.retained[topic] == b"not_home")
        n = len(b.seen); del self.devs["tel"]; br.nudge(); until(lambda: topic not in b.retained)
        sent = [json.loads(p)["components"].get("device_tel") for t, p, _ in b.seen[n:] if t == CONFIG]
        self.assertEqual(sent, [{"platform": "device_tracker"}, None])

    def test_a_device_never_seen_is_away_at_once(self):
        self.devs = {"tel": ("Téléphone", False)}
        b = self.broker(); self.bridge(b); until(lambda: b.retained.get("netstat_ubi/device/tel") == b"not_home")

    def test_a_wrong_account_waits_and_says_so(self):
        b = self.broker(user="a", password="b"); br, *_ = self.bridge(b, **ACCOUNT)
        until(lambda: br.retry.error)
        self.assertEqual(br.retry.error, "auth"); time.sleep(.1); self.assertEqual(len(b.connects), 1)

    def test_a_failing_measure_is_an_error_not_a_dead_thread(self):
        b = self.broker(); br, _, t = self.bridge(b); until(lambda: STATE in b.retained)
        self.state = None; br.nudge(); until(lambda: br.retry.error); self.assertTrue(t.is_alive())

    def test_identifiers_are_safe_in_a_topic(self):
        self.assertEqual([slug(x) for x in ("AA:bb:0c", "192.168.0.5", "a/+#b")], ["aa_bb_0c", "192_168_0_5", "a_b"])
