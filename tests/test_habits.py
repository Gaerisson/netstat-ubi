import os, tempfile, unittest
from app.store import Store
from app.threats import Threats
from tests.test_threats import ev

CAM, NAS, DAY = "192.168.9.30", "192.168.9.40", 86400
GB = 10 ** 9


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.now = 1.8e9
        self.st = Store(os.path.join(self.d.name, "n.db"), clock=lambda: self.now)
        self.t = Threats(self.st, clock=lambda: self.now, learn=0)

    def tearDown(self): self.st.close(); self.d.cleanup()

    def seen(self, src, dst, p=443, dom="", b=0, dt=0.0):
        """Une connexion sortante, enregistrée puis examinée comme en service."""
        self.now += dt; t = int(self.now * 1000)
        e = {**ev(src=src, dst=dst, p=p, s="out", b=b, x=""), "t": t, "r": t, "rule": "", "z": "", "redir": 0, "dom": dom, "sure": 1, "ms": None}
        self.st.add(e); self.t.add(e)

    def check(self, ids=None):
        self.st.flush(); self.t.habits.check(ids or {}); return self.t.take()

    def week(self):
        """Sept jours d'observation : la caméra et le NAS parlent à leur service habituel."""
        self.check()
        for _ in range(8 * 4 - 3):
            self.seen(CAM, "5.5.5.5", dom="cloud.cam.example"); self.seen(NAS, "5.5.5.6", dom="nas.example"); self.now += DAY / 4; self.check()

    def beat(self, src=CAM, dst="6.6.6.6", every=60, n=20, jitter=0.0, **k):
        for i in range(n): self.seen(src, dst, dt=every * (1 + jitter * (-1) ** i), **k)
        return [r for r in self.check() if r["kind"] == "beacon"]


class Beacon(Base):
    def test_regular_contacts_to_a_new_rare_destination_are_suspect(self):
        self.week(); r, = self.beat()
        self.assertEqual((r["src"], r["sev"], r["data"]["name"], r["data"]["port"], r["data"]["every"]), (CAM, "warn", "6.6.6.6", 443, 60))
        self.assertEqual(self.beat(), [])

    def test_nothing_is_said_during_the_first_week(self):
        self.check(); self.seen(CAM, "5.5.5.5"); self.now += 3 * DAY; self.assertEqual(self.beat(), [])

    def test_habits_irregular_shared_or_time_contacts_are_ignored(self):
        self.week()
        self.assertEqual(self.beat(dst="5.5.5.5", dom="cloud.cam.example"), [])
        self.assertEqual(self.beat(dst="6.6.6.7", jitter=0.5), [])
        self.seen(NAS, "6.6.6.8"); self.assertEqual(self.beat(dst="6.6.6.8"), [])
        self.assertEqual(self.beat(dst="6.6.6.9", p=123), [])
        self.assertEqual(self.beat(dst="6.6.6.10", every=5), [])
        self.assertEqual(self.beat(dst="6.6.6.11", b=1), [])

    def test_a_new_device_and_a_normal_destination_are_ignored(self):
        self.week(); self.assertEqual(self.beat(src="192.168.9.99"), [])
        self.t.normal = {"6.6.6.6"}; self.assertEqual(self.beat(), [])


class Mail(Base):
    def test_direct_mail_from_a_device_that_never_sends_is_suspect(self):
        self.week(); self.seen(CAM, "7.7.7.7", p=25); r, = self.check()
        self.assertEqual((r["kind"], r["src"], r["sev"], r["data"]["dst"]), ("spam", CAM, "warn", "7.7.7.7"))
        self.seen(CAM, "7.7.7.8", p=25); self.assertEqual(self.check(), [])

    def test_a_usual_sender_or_a_blocked_attempt_is_ignored(self):
        self.seen(NAS, "7.7.7.7", p=25); self.week(); self.seen(NAS, "7.7.7.7", p=25); self.seen(CAM, "7.7.7.7", p=25, b=1)
        self.assertEqual(self.check(), [])


class Names(Base):
    def ask(self, l, dt=1.0):
        for d in l: self.now += dt; self.t.dns(CAM, d, 0, True)
        return self.check()

    def test_a_burst_of_missing_domains_is_suspect(self):
        self.week(); r, = self.ask([f"x{i}kq.com" for i in range(30)])
        self.assertEqual((r["kind"], r["sev"], r["data"]["count"], len(r["data"]["doms"])), ("dga", "warn", 30, 5))

    def test_local_names_one_domain_slow_or_early_bursts_are_ignored(self):
        self.assertEqual(self.ask([f"x{i}kq.com" for i in range(40)]), [])
        self.week()
        self.assertEqual(self.ask([f"h{i}" for i in range(40)] + [f"h{i}.lan" for i in range(40)] + [f"{i}.1.168.192.in-addr.arpa" for i in range(40)]), [])
        self.assertEqual(self.ask([f"h{i}.same.example" for i in range(40)]), [])
        self.assertEqual(self.ask([f"y{i}kq.com" for i in range(40)], dt=60), [])


class Volume(Base):
    IDS = {"aa": CAM}

    def send(self, gb): self.st.volume_add([("aa", 0, int(gb * GB))])

    def days(self, gb):
        self.check()
        for _ in range(8): self.send(gb); self.now += DAY; self.check()

    def test_an_unusual_outgoing_volume_is_suspect(self):
        self.days(0.5); self.send(20); r, = self.check(self.IDS)
        self.assertEqual((r["kind"], r["src"], r["sev"], r["data"]["value"], r["data"]["usual"]), ("exfil", CAM, "warn", 20, 0.5))

    def test_a_usual_or_small_volume_is_ignored(self):
        self.days(6); self.send(20); self.assertEqual(self.check(self.IDS), [])

    def test_a_small_volume_is_ignored(self):
        self.days(0.01); self.send(3); self.assertEqual(self.check(self.IDS), [])

    def test_too_little_history_says_nothing(self):
        self.check(); self.send(20); self.assertEqual(self.check(self.IDS), [])
