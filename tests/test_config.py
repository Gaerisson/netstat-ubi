import json, os, tempfile, unittest
from app.config import Config, Bad


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); self.p = os.path.join(self.d.name, "config.json")

    def tearDown(self): self.d.cleanup()
    def new(self): return Config(self.p)


class Conf(Base):
    def test_fresh_install_needs_setup_and_every_source_is_off(self):
        c = self.new()
        self.assertFalse(c["setup"]); self.assertEqual([c[s]["enabled"] for s in ("unifi", "adguard", "ha")], [False] * 3)
        self.assertEqual(c["auth"]["mode"], "open"); self.assertEqual(c["refresh"]["isp"], 2)

    def test_a_saved_file_without_access_choice_is_not_open(self):
        with open(self.p, "w") as f: f.write('{"setup": true}')
        self.assertEqual(self.new()["auth"]["mode"], "")

    def test_widgets_have_a_size_and_options(self):
        c = self.new(); w = [{"id": "flow", "w": 8, "h": 5}, "pulse", {"id": "table", "w": 12, "h": 6, "o": {"rows": 12, "only": "b"}}]
        c.update({"overview": w, "views": [{"id": "mur", "name": "Mur", "panels": w}]})
        self.assertEqual(self.new()["overview"], w); self.assertEqual(self.new()["views"][0]["panels"], w)
        for bad in ({"id": "flow", "w": 13, "h": 4}, {"id": "flow", "w": 6, "h": 1}, {"id": "../x", "w": 6, "h": 4}, {"id": "a", "w": 6, "h": 4, "x": 1},
                    {"id": "a", "w": 6, "h": 4, "o": {"k": [1]}}, {"id": "a", "w": 6, "h": 4, "o": {"k": "x" * 2000}}, {"id": "a", "w": 6, "h": 4, "o": [1]}, 3):
            with self.assertRaises(Bad): c.update({"overview": [bad]})
        with self.assertRaises(Bad): c.update({"refresh": {"isp": 0}})

    def test_secrets_never_leave(self):
        c = self.new(); c.update({"unifi": {"enabled": True, "url": "https://192.168.1.1", "key": "sesame"},
                                  "alerts": {"channels": {"ntfy": {"on": True, "url": "https://ntfy.sh/hush"}}}})
        c.set_password("correct horse battery")
        t = json.dumps(c.public())
        for s in ("sesame", "hush", c["auth"]["hash"]): self.assertNotIn(s, t)
        self.assertEqual(c.public()["unifi"]["key"], True); self.assertEqual(c.public()["adguard"]["password"], False)

    def test_every_alert_rule_can_be_saved(self):
        from app.alerts import RULES
        c = self.new(); c.update({"alerts": {"rules": {k: {"on": False} for k in RULES}}})     # la page les envoie toutes à chaque fois
        self.assertEqual(set(self.new()["alerts"]["rules"]), set(RULES))

    def test_alert_channels_are_checked_and_completed(self):
        c = self.new(); ch = c["alerts"]["channels"]; self.assertEqual(ch["telegram"], {"on": False, "token": "", "chat": "", "min": "info"}); self.assertEqual(ch["ntfy"]["min"], "info")
        ok = "12345:" + "a" * 35; f = lambda **t: c.update({"alerts": {"channels": {"telegram": t}}}); f(token=ok, chat="-1001234"); f(chat="@maison_1")
        for bad in ({"token": "x"}, {"token": ok + "/../x"}, {"token": ok + "\n"}, {"chat": "a b"}, {"chat": "42?x=1"}, {"min": "all"}):
            with self.subTest(bad), self.assertRaises(Bad): f(**bad)
        for bad in ({"quiet": {"from": 24}}, {"group": 301}, {"weekly": {"day": 7}}):
            with self.subTest(bad), self.assertRaises(Bad): c.update({"alerts": bad})
        self.assertNotIn(ok, json.dumps(c.public()))

    def test_blank_secret_keeps_the_saved_one_and_null_clears_it(self):
        c = self.new(); c.update({"unifi": {"url": "https://192.168.1.1", "key": "k1"}})
        c.update({"unifi": {"key": "", "site": "maison"}}); self.assertEqual(self.new()["unifi"]["key"], "k1")
        c.update({"unifi": {"key": None}}); self.assertEqual(self.new()["unifi"]["key"], "")

    def test_changing_the_address_drops_the_secret_and_the_certificate(self):
        c = self.new(); c.update({"adguard": {"url": "http://192.168.1.2", "user": "u", "password": "p"}}); c.pin("adguard", "aa")
        with self.assertRaises(Bad) as x: c.update({"adguard": {"url": "http://evil.example"}})
        self.assertEqual(x.exception.args, ("secret", "adguard.password")); self.assertEqual(c["adguard"]["url"], "http://192.168.1.2")
        c.update({"adguard": {"url": "http://192.168.1.3", "password": "p2"}}); self.assertEqual(c["adguard"]["pin"], "")

    def test_bad_values_are_refused_and_nothing_is_saved(self):
        c = self.new()
        for patch, field in (({"unifi": {"url": "ftp://x"}}, "unifi.url"), ({"refresh": {"ui": 0}}, "refresh.ui"), ({"keep": {"hours": "x"}}, "keep.hours"),
                             ({"nope": 1}, "nope"), ({"views": [{"id": "../x", "name": "a"}]}, "views"), ({"unifi": []}, "unifi"),
                             ({"unifi": {"url": "https://u:p@h"}}, "unifi.url"), ({"lang": "de"}, "lang"), ({"auth": {"hash": "x"}}, "auth"), ({"setup": True}, "setup")):
            with self.assertRaises(Bad) as x: c.update({"keep": {"mb": 200}, **patch})
            self.assertEqual(x.exception.args[1], field)
        self.assertEqual(c["keep"]["mb"], 1024); self.assertFalse(os.path.exists(self.p))

    def test_devices_and_views(self):
        c = self.new(); c.update({"devices": {"aa:bb": {"name": "Télé", "hidden": True}}}); c.update({"devices": {"aa:bb": {"lan": True}}})
        self.assertEqual(c["devices"]["aa:bb"], {"name": "Télé", "hidden": True, "lan": True})
        c.update({"devices": {"aa:bb": None}}); self.assertEqual(c["devices"], {})
        c.update({"views": [{"id": "bloque", "name": "Bloqué", "f": {"b": 1, "s": "in"}, "panels": ["pulse"], "theme": "neon", "kiosk": True}]})
        self.assertEqual(self.new()["views"][0]["f"]["b"], 1)

    def test_view_keeps_its_columns(self):
        c = self.new(); v = {"id": "a", "name": "A", "cols": "t,src:220,-why"}; c.update({"views": [v]})
        self.assertEqual(self.new()["views"][0]["cols"], "t,src:220,-why")
        with self.assertRaises(Bad): c.update({"views": [{**v, "cols": "<b>"}]})

    def test_password(self):
        c = self.new(); self.assertFalse(c.check("x"))
        with self.assertRaises(Bad): c.set_password("short")
        c.set_password("correct horse battery"); d = self.new()
        self.assertTrue(d.check("correct horse battery")); self.assertFalse(d.check("other password")); self.assertNotIn("horse", json.dumps(d.d))
        self.assertEqual(d["auth"]["mode"], "password")

    def test_damaged_file_is_set_aside(self):
        open(self.p, "w").close(); os.truncate(self.p, 3); c = self.new()
        self.assertFalse(c["setup"]); self.assertTrue(os.path.exists(self.p + ".bad")); self.assertEqual(c["auth"]["mode"], "")

    def test_syslog_defaults_to_the_gateway(self):
        c = self.new(); self.assertEqual(c.senders(), []); c.update({"unifi": {"url": "https://192.168.1.1:443", "key": "k"}})
        self.assertEqual(c.senders(), ["192.168.1.1"]); c.update({"syslog": {"senders": ["10.0.0.1"]}}); self.assertEqual(c.senders(), ["192.168.1.1", "10.0.0.1"])

    def test_the_reputation_lists_are_off_and_their_key_stays_hidden(self):
        c = self.new(); self.assertEqual(c["intel"], {"enabled": False, "key": "", "ok": []})
        c.update({"intel": {"enabled": True, "key": "abc", "ok": ["45.66.77.88", "Evil.Example", "2001:DB8::1"]}})
        self.assertEqual(c["intel"]["ok"], ["45.66.77.88", "evil.example", "2001:db8::1"]); self.assertIs(c.public()["intel"]["key"], True)
        for bad in ("pas un nom", "http://a.example", "", "1.2.3.4/24", "a", 5):
            with self.subTest(bad=bad), self.assertRaises(Bad): c.update({"intel": {"ok": [bad]}})


if __name__ == "__main__": unittest.main()


class Proxmoxes(Base):
    """Plusieurs serveurs Proxmox, et reprise de l'ancien réglage unique."""
    def old(self, p):
        with open(self.p, "w", encoding="utf-8") as f:
            json.dump({"setup": True, "auth": {"mode": "open"}, "proxmox": p}, f)
        return self.new()

    def test_the_former_single_server_is_kept_with_its_token_and_certificate(self):
        c = self.old({"enabled": True, "url": "https://p.test:8006", "token": "a@b!c=d", "pin": "ab"})
        self.assertEqual(c["proxmox"], {"pve": {"enabled": True, "name": "", "url": "https://p.test:8006", "token": "a@b!c=d", "pin": "ab"}})
        c.update({"proxmox": {"labo": {"url": "https://q.test:8006", "token": "e"}}})
        self.assertEqual(sorted(self.new()["proxmox"]), ["labo", "pve"])

    def test_the_former_empty_setting_leaves_no_server(self):
        c = self.old({"enabled": False, "url": "", "token": "", "pin": ""})
        self.assertEqual((c["proxmox"], c["auth"]["mode"]), ({}, "open"))

    def test_a_machine_forgets_the_certificate_of_its_former_address(self):
        c = self.new()
        c.update({"machines": {"pc": {"name": "Bureau", "url": "https://pc.test:9182"}}})
        c.pin("machines:pc", "11")
        self.assertEqual(self.new()["machines"], {"pc": {"enabled": True, "name": "Bureau", "url": "https://pc.test:9182", "pin": "11"}})
        c.update({"machines": {"pc": {"url": "http://pc.test:9182"}}})
        self.assertEqual(c["machines"]["pc"]["pin"], "")
        c.update({"machines": {"pc": None}})
        self.assertEqual(c["machines"], {})

    def test_a_server_token_does_not_follow_a_new_address(self):
        c = self.new()
        c.update({"proxmox": {"a": {"url": "https://a.test:8006", "token": "t"}, "b": {"url": "https://b.test:8006", "token": "u"}}})
        c.pin("proxmox:a", "11"); c.pin("proxmox:b", "22"); c.pin("proxmox:gone", "33")
        with self.assertRaises(Bad) as x:
            c.update({"proxmox": {"a": {"url": "https://z.test:8006"}}})
        self.assertEqual((x.exception.args[0], c["proxmox"]["a"]["url"]), ("secret", "https://a.test:8006"))
        c.update({"proxmox": {"a": {"url": "https://z.test:8006", "token": "v"}}})
        self.assertEqual((c["proxmox"]["a"]["pin"], c["proxmox"]["b"]["pin"], sorted(c["proxmox"])), ("", "22", ["a", "b"]))
        c.update({"proxmox": {"a": None}})
        self.assertEqual(list(c["proxmox"]), ["b"])


class Topo(Base):
    SW = {"baie": {"name": "Baie", "host": "192.168.1.9", "version": "2c", "community": "tres-secret", "password": "autre-secret"}}

    def test_switch_secrets_never_leave(self):
        c = self.new(); c.update({"switches": self.SW}); out = json.dumps(c.public())
        self.assertNotIn("tres-secret", out); self.assertNotIn("autre-secret", out)
        self.assertEqual(self.new()["switches"]["baie"]["community"], "tres-secret")
        self.assertEqual(c["switches"]["baie"]["port"], 161)

    def test_secret_does_not_follow_a_new_address(self):
        c = self.new(); c.update({"switches": self.SW})
        with self.assertRaises(Bad): c.update({"switches": {"baie": {"host": "192.168.1.66"}}})
        self.assertEqual(c["switches"]["baie"]["host"], "192.168.1.9")
        c.update({"switches": {"baie": {"host": "192.168.1.66", "community": "x", "password": "y"}}})
        self.assertEqual(c["switches"]["baie"]["host"], "192.168.1.66")

    def test_reading_a_web_page_needs_the_password_again(self):
        c = self.new(); c.update({"switches": {"baie": {**self.SW["baie"], "version": "3", "user": "u"}}})
        with self.assertRaises(Bad) as x: c.update({"switches": {"baie": {"version": "web"}}})
        self.assertEqual((x.exception.args[0], c["switches"]["baie"]["version"]), ("secret", "3"))
        c.update({"switches": {"baie": {"version": "web", "password": "page"}}}); c.update({"switches": {"baie": {"name": "Bureau"}}})
        self.assertEqual((c["switches"]["baie"]["version"], c["switches"]["baie"]["password"]), ("web", "page"))

    def test_node_edits_and_reset(self):
        c = self.new(); c.update({"topo": {"nodes": {"02:00:00:00:00:01": {"name": "Baie", "x": 12.5, "y": -40}}}})
        self.assertEqual(c["topo"]["nodes"]["02:00:00:00:00:01"]["name"], "Baie")
        c.update({"topo": {"nodes": {"02:00:00:00:00:01": None}}}); self.assertEqual(c["topo"]["nodes"], {})
        for bad in ({"icon": "x<y"}, {"port": "a"}, {"x": "1"}):
            with self.assertRaises(Bad): c.update({"topo": {"nodes": {"02:00:00:00:00:01": bad}}})

    def test_removing_an_added_node_drops_its_links(self):
        c = self.new(); sw = "02:00:00:00:00:01"
        c.update({"topo": {"nodes": {"m:garage": {"name": "Garage", "added": "sw"}, sw: {"name": "Baie"}},
                           "links": {"l1": {"a": "m:garage", "b": sw}, "l2": {"a": sw, "b": "02:00:00:00:00:02"}}}})
        c.update({"topo": {"nodes": {sw: None}}}); self.assertEqual(len(c["topo"]["links"]), 2)      # détecté : seules ses retouches partent
        c.update({"topo": {"nodes": {"m:garage": None}}}); self.assertEqual(list(c["topo"]["links"]), ["l2"])
