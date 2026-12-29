import json, os, tempfile, unittest
from app.modules import intel
from app.modules.intel import Intel, drop, feodo, threatfox, urlhaus

DAY = 86400
C2, BADNET = "45.66.77.88", "1.10.16.0/20"


def j(x): return json.dumps(x).encode()
def feo(*ips): return j([{"ip_address": i, "port": 443, "status": "online", "malware": "Emotet", "first_seen": "2026-12-01 10:00:00", "last_online": "2026-12-28"} for i in ips])


def dro(*nets, records=None):
    rows = [json.dumps({"cidr": n, "sblid": "SBL1", "rir": "ripencc"}) for n in nets]
    return "\n".join([*rows, json.dumps({"type": "metadata", "timestamp": 1.8e9, "records": len(nets) if records is None else records, "copyright": "(c) Spamhaus"})]).encode()


def uh(*hosts): return j({"query_status": "ok", "urls": [{"host": h, "url_status": "online", "threat": "malware_download", "date_added": "2026-12-28 09:00:00 UTC"} for h in hosts]})
def tf(*rows): return j({"query_status": "ok", "data": [{"ioc": i, "ioc_type": t, "confidence_level": c, "malware_printable": "Remcos", "threat_type": "botnet_cc", "first_seen": "2026-12-28 09:00:00 UTC"} for i, t, c in rows]})


class Parsers(unittest.TestCase):
    def test_feodo_gives_the_address_the_malware_and_the_date(self):
        self.assertEqual(feodo(feo(C2)), {C2: ["ip", "Emotet", "2026-12-28"]})

    def test_an_empty_feodo_list_is_valid_but_a_cut_one_is_not(self):
        self.assertEqual(feodo(b"[]"), {})
        for bad in (feo(C2)[:-20], b"", b"<html>", b"{}", j([{"x": 1}])):
            with self.assertRaises(ValueError): feodo(bad)

    def test_drop_checks_its_own_number_of_entries(self):
        self.assertEqual(list(drop(dro(BADNET))), [BADNET])
        whole = dro(BADNET, "2.56.0.0/16")
        for bad in (dro(BADNET, records=5), whole.split(b"\n", 1)[1], whole.rsplit(b"\n", 1)[0], whole[:40], b""):
            with self.assertRaises(ValueError): drop(bad)

    def test_private_or_huge_networks_never_enter_the_index(self):
        self.assertEqual(list(drop(dro("192.168.0.0/16", "0.0.0.0/0", "10.0.0.0/8", BADNET))), [BADNET])
        self.assertEqual(feodo(feo("192.168.1.4", C2)).keys(), {C2})

    def test_urlhaus_leaves_shared_platforms_out(self):
        self.assertEqual(list(urlhaus(uh("evil.example", "raw.githubusercontent.com", "cdn.discordapp.com", "45.1.2.3", "192.168.1.1"))), ["evil.example", "45.1.2.3"])

    def test_threatfox_keeps_sure_domains_and_addresses_only(self):
        got = threatfox(tf(("bad.example", "domain", 100), ("weak.example", "domain", 50), ("45.9.9.9:4443", "ip:port", 90), ("abc", "md5_hash", 100), ("github.com", "domain", 100)))
        self.assertEqual({k: v[0] for k, v in got.items()}, {"bad.example": "tree", "45.9.9.9": "ip"})

    def test_no_result_is_not_a_failure_but_a_refusal_is(self):
        self.assertEqual(urlhaus(j({"query_status": "no_results"})), {})
        for f in (urlhaus, threatfox):
            with self.assertRaises(ValueError): f(j({"query_status": "illegal_days"}))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self.now = 1.8e9; self.calls = []; self.changed = 0
        self.raw = {"feodo": feo(C2), "drop4": dro(BADNET), "drop6": dro("2a00:1::/32"), "urlhaus": uh("evil.example"), "threatfox": tf(("bad.example", "domain", 100))}

    def tearDown(self): self.d.cleanup()

    def fetch(self, name, key):
        self.calls.append((name, key)); x = self.raw[name]
        if isinstance(x, Exception): raise x
        return x

    def hit(self): self.changed += 1
    def make(self, key="k1"): return Intel(key, self.d.name, fetch=self.fetch, clock=lambda: self.now, changed=self.hit)
    def row(self, m, name): return next(r for r in m.net["lists"] if r["id"] == name)


class Module(Base):
    def test_addresses_networks_and_domains_are_found(self):
        m = self.make(); m.poll()
        self.assertEqual(m.ip(C2), {"list": "feodo", "why": "Emotet", "date": "2026-12-28"})
        self.assertEqual(m.ip("1.10.31.255")["list"], "drop4")
        self.assertEqual(m.ip("2a00:1::5")["list"], "drop6")
        for clean in ("1.10.32.0", "8.8.8.8", "", "x", "2a00:2::5"): self.assertIsNone(m.ip(clean))
        self.assertEqual(m.dom("a.b.bad.example")["list"], "threatfox")
        self.assertEqual(m.dom("evil.example")["list"], "urlhaus")
        for clean in ("www.evil.example", "example", "notbad.example", "", "."): self.assertIsNone(m.dom(clean))

    def test_without_a_key_only_the_open_lists_are_asked(self):
        m = self.make(key=""); m.poll()
        self.assertEqual([n for n, _ in self.calls], ["feodo", "drop4", "drop6"])
        self.assertEqual({r["id"] for r in m.net["lists"] if r["off"]}, {"urlhaus", "threatfox"})

    def test_the_key_only_goes_to_the_lists_that_need_it(self):
        self.make().poll()
        self.assertEqual({n for n, k in self.calls if k}, {"urlhaus", "threatfox"})

    def test_lists_are_kept_on_disk_without_the_key_and_not_asked_again(self):
        self.make("top-secret").poll(); self.calls.clear()
        m = self.make("top-secret")
        self.assertTrue(m.ip(C2)); m.poll()
        self.assertEqual((self.calls, self.changed), ([], 1))
        for f in os.listdir(self.d.name):
            with open(os.path.join(self.d.name, f), encoding="utf-8") as r: self.assertNotIn("top-secret", r.read())

    def test_open_lists_are_asked_once_a_day_even_after_a_failure(self):
        m = self.make(""); m.poll(); self.calls.clear()
        self.now += DAY - 60; m.poll(); self.assertEqual(self.calls, [])
        self.now += 61; self.raw["drop4"] = b"cut"; m.poll(); self.assertEqual(len(self.calls), 3)
        self.calls.clear(); self.now += 3600; m.poll(); self.assertEqual(self.calls, [])

    def test_a_damaged_list_keeps_the_previous_one(self):
        m = self.make(); m.poll()
        self.now += 2 * DAY; self.raw["drop4"] = dro(BADNET, records=9); self.raw["feodo"] = b"<html>"; m.poll()
        self.assertTrue(m.ip(C2) and m.ip("1.10.16.1"))
        self.assertEqual((self.row(m, "drop4")["err"], self.row(m, "feodo")["err"], self.row(m, "drop6")["err"]), ("truncated", "parse", None))

    def test_a_sharply_reduced_list_waits_for_confirmation(self):
        nets = [f"5.{i}.0.0/16" for i in range(60)]
        self.raw["drop4"] = dro(*nets); m = self.make(); m.poll()
        self.raw["drop4"] = dro(BADNET)
        for n in (1, 2):
            self.now += 2 * DAY; m.poll()
            self.assertTrue(m.ip("5.3.0.1")); self.assertEqual(self.row(m, "drop4")["err"], "reduced")
        self.now += 2 * DAY; m.poll()
        self.assertIsNone(m.ip("5.3.0.1")); self.assertTrue(m.ip("1.10.16.1")); self.assertIsNone(self.row(m, "drop4")["err"])

    def test_a_refused_key_does_not_stop_the_other_lists(self):
        from app.net import HttpError
        self.raw["urlhaus"] = self.raw["threatfox"] = HttpError(401)
        m = self.make(); m.poll()
        self.assertTrue(m.ip(C2)); self.assertEqual(self.row(m, "urlhaus")["err"], "auth")

    def test_a_list_goes_stale_after_seven_days(self):
        m = self.make(""); m.poll(); self.assertEqual(m.stale(), [])
        for k in self.raw: self.raw[k] = OSError("down")
        self.now += 7.5 * DAY; m.poll()
        self.assertEqual({r["id"] for r in m.stale()}, {"feodo", "drop4", "drop6"})
        self.assertTrue(m.ip(C2))

    def test_a_list_never_received_goes_stale_too(self):
        for k in self.raw: self.raw[k] = OSError("down")
        m = self.make("")
        with self.assertRaises(OSError): m.poll()
        self.now += 8 * DAY
        self.assertEqual(len(self.make("").stale()), 3)

    def test_recent_lists_add_up_and_forget_after_a_month(self):
        m = self.make(); m.poll()
        self.raw["urlhaus"] = uh("other.example"); self.now += DAY; m.poll()
        self.assertTrue(m.dom("evil.example") and m.dom("other.example"))
        self.now += 31 * DAY; m.poll()
        self.assertIsNone(m.dom("evil.example")); self.assertTrue(m.dom("other.example"))

    def test_history_is_read_again_only_when_a_list_changed(self):
        m = self.make(); m.poll(); self.assertEqual(self.changed, 1)
        self.now += 2 * DAY; m.poll(); self.assertEqual(self.changed, 1)
        self.raw["feodo"] = feo(C2, "45.66.77.89"); self.now += 2 * DAY; m.poll(); self.assertEqual(self.changed, 2)

    def test_a_damaged_file_on_disk_is_ignored(self):
        with open(os.path.join(self.d.name, intel.FILE), "w") as f: f.write('{"feodo": {"rows": 3')
        m = self.make(); self.assertIsNone(m.ip(C2)); m.poll(); self.assertTrue(m.ip(C2))


class Download(unittest.TestCase):
    def ask(self, name, key):
        got = []
        class Fake:
            def __init__(self, base, headers, **k): got.append((base, headers))
            def send(self, *a): got.append(a); return b"[]"
            def close(self): got.append("closed")
        real, intel.Client = intel.Client, Fake
        try: intel.download(name, key)
        finally: intel.Client = real
        return got

    def test_threatfox_is_asked_with_a_json_body_and_the_key(self):
        (base, h), sent, end = self.ask("threatfox", "k1")
        self.assertEqual((h["Auth-Key"], sent[0], json.loads(sent[2]), sent[3], end), ("k1", "POST", {"query": "get_iocs", "days": 7}, {"Content-Type": "application/json"}, "closed"))
        self.assertTrue(base.startswith("https://"))

    def test_a_public_list_is_a_plain_read_without_any_key(self):
        (base, h), sent, _ = self.ask("feodo", "")
        self.assertEqual((sent[0], len(sent)), ("GET", 2)); self.assertNotIn("Auth-Key", h)
