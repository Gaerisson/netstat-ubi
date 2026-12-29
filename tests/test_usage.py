import sqlite3
from app.store import SCHEMA, Store
from app.usage import Meter
from tests.test_store import Base, ev


def c(i="aa", rx=0, tx=0, up=9999):
    return {"id": i, "rx": rx, "tx": tx, "uptime": up}


class Meters(Base):
    def test_first_reading_is_only_a_starting_point(self):
        m = Meter()
        self.assertEqual(m.feed([c(rx=500)], 0), [])
        self.assertEqual(m.feed([c(rx=700, tx=30)], 10), [("aa", 200, 30)])
        self.assertEqual(m.feed([c(rx=700, tx=30)], 20), [])

    def test_reset_counts_the_new_value_only_for_a_fresh_connection(self):
        m = Meter(); m.feed([c(rx=5000, tx=5000)], 0)
        self.assertEqual(m.feed([c(rx=80, tx=20, up=8)], 10), [("aa", 80, 20)])
        self.assertEqual(m.feed([c(rx=40, tx=10, up=90000)], 20), [])
        self.assertEqual(m.feed([c(rx=50, tx=10, up=90010)], 30), [("aa", 10, 0)])

    def test_long_gap_missing_and_absurd_values(self):
        m = Meter(); m.feed([c(rx=10)], 0)
        self.assertEqual(m.feed([c(rx=99999)], 2000), [])
        self.assertEqual(m.feed([c(rx=None, tx=None)], 2010), [])
        self.assertEqual(m.feed([c(rx=10 ** 15)], 2020), [])
        self.assertEqual(m.feed([c(rx=10 ** 15 + 7)], 2030), [("aa", 7, 0)])


class Volumes(Base):
    def test_totals_by_period_survive_a_restart(self):
        self.st.volume_add([("aa", 100, 10)]); self.now += 5 * 3600
        self.st.volume_add([("aa", 7, 1), ("bb", 50, 0)])
        self.assertEqual(self.st.volumes(3600), {"aa": [7, 1], "bb": [50, 0]})
        self.st.flush(True); self.st.volume_add([("aa", 3, 0)])
        self.assertEqual(self.st.volumes(86400), {"aa": [110, 11], "bb": [50, 0]})
        self.st.close(); self.st = self.new()
        self.assertEqual(self.st.volumes(86400)["aa"], [110, 11])

    def test_series_of_one_device_and_purge(self):
        self.st.volume_add([("aa", 100, 10), ("bb", 1, 1)]); self.now += 7200; self.st.volume_add([("aa", 5, 5)])
        p = self.st.volume_series("aa", 86400, 24)["points"]
        self.assertEqual([x[1:] for x in p], [[100, 10], [5, 5]])
        self.assertEqual(sum(x[1] for x in self.st.volume_series("", 86400, 24)["points"]), 106)
        self.st.flush(True); self.now += 40 * 86400; self.st.purge()
        self.assertEqual(self.st.db.execute("select count(*) from vol").fetchone()[0], 0)


class Rolls(Base):
    def test_application_type_and_country_by_device(self):
        self.st.add(ev(self.now, dom="www.netflix.com", cc="US"))
        self.st.add(ev(self.now, k="dns", s="dns", dst="", p=0, pr="A", dom="netflix.com", b=1))
        self.st.add(ev(self.now, s="in", src="203.0.113.9", dst="192.168.1.3", cc="FR", p=22, b=1))
        self.assertEqual(self.st.tops("a", 3600), [["netflix", 1, 1, 1]])
        self.assertEqual(sorted(self.st.tops("y", 3600)), [["media", 1, 0, 1], ["remote", 0, 1, 1]])
        self.assertEqual(sorted(self.st.tops("c", 3600)), [["iFR", 0, 1, 1], ["oUS", 1, 0, 1]])
        self.st.flush(True)
        self.assertEqual(self.st.tops("a", 3600, devs=["192.168.1.3"]), [])
        self.assertEqual(self.st.tops("c", 3600, hide=["192.168.1.2"]), [["iFR", 0, 1, 1]])
        self.assertEqual(self.st.main("a", 3600), {"192.168.1.2": ["netflix"]})

    def test_domain_found_later_moves_the_count(self):
        e = self.st.add(ev(self.now)); self.st.flush(True)
        self.st.name_domain("192.168.1.2", "203.0.113.1", "discord.gg")
        self.assertEqual((e["a"], e["y"]), ("discord", "call"))
        self.assertEqual(self.st.tops("a", 3600), [["discord", 1, 0, 1]])
        self.assertEqual(self.st.tops("y", 3600), [["call", 1, 0, 1]])

    def test_database_from_1_1_is_upgraded(self):
        self.st.close()
        p = self.path + "old"
        db = sqlite3.connect(p); db.executescript(SCHEMA.replace(",a text,y text,x text)", ")"))
        self.assertNotIn("y", [r[1] for r in db.execute("pragma table_info(ev)")])
        db.execute("insert into ev(i,t,r,k,s,b,src,dst,n) values(1,?,?,'fw','out',0,'a','b',1)", (int(self.now * 1000),) * 2); db.commit(); db.close()
        self.st = Store(p, clock=lambda: self.now)
        self.assertEqual(self.st.search("")["total"], 1)


class Filters(Base):
    def test_each_filter(self):
        self.st.add(ev(self.now - 7200, dom="www.netflix.com", cc="US")); self.now += 1
        self.st.add(ev(self.now, p=53, pr="UDP", dst="198.51.100.1", cc="FR")); self.st.flush(True)
        n = lambda **k: [r["p"] for r in self.st.search("", **k)["rows"]]
        self.assertEqual(n(app="netflix"), [443]); self.assertEqual(n(talk="dns"), [53]); self.assertEqual(n(cc="FR"), [53])
        self.assertEqual(n(pr="udp"), [53]); self.assertEqual(n(port=443), [443]); self.assertEqual(n(since=3600), [53])
        self.assertEqual(n(app="netflix", cc="FR"), []); self.assertEqual(n(), [53, 443])
