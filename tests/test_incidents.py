import unittest
from app.incidents import bundle
from tests import test_alerts, test_monitor

M = 60_000


def row(i, kind, t, end=None, dev="", sev="warn", ack=0, **data):
    return {"i": i, "kind": kind, "sev": sev, "dev": dev, "data": data, "t": t * M, "end": None if end is None else end * M, "ack": ack}


class Bundle(unittest.TestCase):
    def go(self, *rows, now=1000, mute=None):
        return bundle(sorted(rows, key=lambda r: -r["i"]), now * M, mute or {})

    def test_the_same_trouble_coming_back_is_one_incident(self):
        x, = self.go(row(1, "wan_lat", 0, 5, "WAN", value=90), row(2, "wan_lat", 60, 62, "WAN", value=120), row(3, "wan_lat", 100, None, "WAN", value=80))
        self.assertEqual((x["i"], x["n"], x["t"], x["end"], x["data"]["value"], x["ids"]), (3, 3, 0, None, 80, [3, 2, 1]))
        self.assertEqual([r["t"] // M for r in x["runs"]], [100, 60, 0])

    def test_two_troubles_far_apart_or_on_two_devices_stay_apart(self):
        self.assertEqual(len(self.go(row(1, "new_dev", 0, 0, "a"), row(2, "new_dev", 1, 1, "b"))), 2)
        self.assertEqual(len(self.go(row(1, "wan_lat", 0, 5, "WAN"), row(2, "wan_lat", 5 + 361, 370, "WAN"))), 2)

    def test_what_falls_with_the_connection_is_folded_into_it(self):
        x, = self.go(row(1, "mon_down", 9, 30, "site", name="Site"), row(2, "wan_down", 10, 28, "WAN", sev="bad", name="Fibre"), row(3, "source", 11, 29, "cf"), row(4, "wan_switch", 10, 10, "WAN2", sev="info"))
        self.assertEqual((x["kind"], x["sev"], x["t"] // M, x["end"] // M, x["n"]), ("wan_down", "bad", 9, 30, 1))
        self.assertEqual(sorted(w["kind"] for w in x["with"]), ["mon_down", "source", "wan_switch"])
        self.assertEqual(sorted(x["ids"]), [1, 2, 3, 4])

    def test_an_unrelated_or_later_alert_is_not_folded(self):
        self.assertEqual(len(self.go(row(1, "wan_down", 10, 12, "WAN"), row(2, "mon_down", 40, None, "nas"), row(3, "new_dev", 11, 11, "x"))), 3)

    def test_open_ones_first_then_the_latest(self):
        l = self.go(row(1, "disk", 0), row(2, "new_dev", 500, 500, "a"), row(3, "new_dev", 600, 600, "b"))
        self.assertEqual([x["i"] for x in l], [1, 3, 2])

    def test_seen_only_when_everything_was_seen_and_the_snooze_is_told(self):
        a, b = row(1, "wan_lat", 0, 5, "WAN", ack=7), row(2, "wan_lat", 60, None, "WAN")
        self.assertFalse(self.go(a, b)[0]["ack"]); self.assertTrue(self.go(a, {**b, "ack": 7})[0]["ack"])
        self.assertEqual(self.go(a, b, mute={("wan_lat", "WAN"): 2000 * 60})[0]["until"], 2000 * M); self.assertEqual(self.go(a, b)[0]["until"], 0)


class Seen(test_alerts.Kit):
    LAT = {"wans": [{**test_alerts.WAN, "lat": 900}]}

    def up(self):
        for _ in range(3): self.tick(600, **self.LAT)
        return self.a.active()[0]

    def test_seen_and_unseen_from_the_page(self):
        a = self.up(); self.assertFalse(a["ack"])
        self.assertTrue(self.a.seen([a["i"]], True)); self.assertTrue(self.a.active()[0]["ack"]); self.assertTrue(self.st.alerts()[0]["ack"])
        self.assertTrue(self.a.seen([a["i"]], False)); self.assertFalse(self.a.active()[0]["ack"]); self.assertFalse(self.st.alerts()[0]["ack"])
        self.assertFalse(self.a.seen([99999], True))

    def test_seen_on_a_screen_is_kept_with_the_alert(self):
        a = self.up(); self.assertTrue(self.a.ack([a])); self.assertTrue(self.st.alerts()[0]["ack"])

    def test_seen_survives_a_restart(self):
        self.a.seen([self.up()["i"]], True)
        self.a = test_alerts.Alerts(self.conf, self.st, lambda *x: self.sent.append(x), clock=lambda: self.now)
        self.assertTrue(self.up()["ack"])

    def test_a_snoozed_subject_sends_nothing_then_speaks_again_if_it_lasts(self):
        self.a.snooze("wan_lat", "WAN", 2); a = self.up()
        self.assertEqual((self.sent, a["until"] > self.now * 1000, self.a.wall()), ([], True, []))
        self.tick(3600, **self.LAT); self.assertEqual(self.sent, [])
        self.tick(7200, **self.LAT); self.assertEqual([(s[0], s[3]) for s in self.sent], [("wan_lat", False)]); self.assertEqual(self.a.active()[0]["until"], 0)

    def test_a_snooze_survives_a_restart_and_can_be_lifted(self):
        self.a.snooze("wan_lat", "WAN", 24)
        self.a = test_alerts.Alerts(self.conf, self.st, lambda *x: self.sent.append(x), clock=lambda: self.now)
        self.up(); self.assertEqual(self.sent, [])
        self.a.snooze("wan_lat", "WAN", 0); self.tick(5, **self.LAT); self.assertEqual(len(self.sent), 1)

    def test_a_snoozed_event_is_written_but_silent(self):
        self.a.snooze("new_dev", "x", 1); self.tick(new=[{"id": "x", "name": "X"}])
        self.assertEqual((self.sent, self.st.alerts()[0]["kind"], self.a.wall()), ([], "new_dev", []))


class Curve(test_monitor.Loop):
    def fill(self, hours, ms, end=0):
        t = int(self.now) - 3600 * (hours + end)
        self.store.beat_add([("a", t + 300 * k, 1, ms) for k in range(12 * hours)])

    def test_the_day_is_told_in_half_hours(self):
        self.fill(2, 10); self.step(60, self.DOWN); self.step(60); d = self.one()["day"]
        self.assertEqual((len(d), d[0]), (48, [None, None])); self.assertEqual(d[-3], [10, 100]); self.assertLess(d[-1][1], 100)

    def test_the_usual_limit_needs_some_history(self):
        self.fill(3, 10); self.step(0); self.assertIsNone(self.one()["usual"]); self.assertFalse(self.one()["slow"])

    def test_three_answers_far_above_the_usual_are_slow_not_down(self):
        self.fill(30, 10, 1); self.step(60, (True, 90.0, "", None)); x = self.one()
        self.assertEqual((x["usual"], x["limit"], x["slow"]), (10, 30, False))
        self.step(60); self.step(60); self.assertTrue(self.one()["slow"]); self.assertEqual(self.one()["state"], "up")
        self.step(60, (True, 10.0, "", None)); self.assertFalse(self.one()["slow"])

    def test_the_troubles_of_every_check_in_one_list(self):
        self.step(0, self.DOWN); self.step(60); self.step(60); l = self.m.troubles(24)
        self.assertEqual([(x["id"], x["end"], x["why"]) for x in l], [("a", None, "timeout")])


if __name__ == "__main__": unittest.main()
