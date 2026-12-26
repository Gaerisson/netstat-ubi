import json, os, tempfile, unittest
from app.config import Config, Bad


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); self.p = os.path.join(self.d.name, "config.json")

    def tearDown(self): self.d.cleanup()
    def new(self, **env): return Config(self.p, env)


class Conf(Base):
    def test_fresh_install_needs_setup_and_every_source_is_off(self):
        c = self.new()
        self.assertFalse(c["setup"]); self.assertEqual([c[s]["enabled"] for s in ("unifi", "adguard", "ha")], [False] * 3)
        self.assertEqual(c["auth"]["mode"], "open"); self.assertEqual(c["refresh"]["isp"], 2)

    def test_a_password_asked_for_but_refused_never_leaves_the_door_open(self):
        self.assertEqual(self.new(NETSTAT_PASSWORD="court")["auth"]["mode"], "")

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

    def test_password(self):
        c = self.new(); self.assertFalse(c.check("x"))
        with self.assertRaises(Bad): c.set_password("short")
        c.set_password("correct horse battery"); d = self.new()
        self.assertTrue(d.check("correct horse battery")); self.assertFalse(d.check("other password")); self.assertNotIn("horse", json.dumps(d.d))
        self.assertEqual(d["auth"]["mode"], "password")

    def test_auth_off_wins_over_a_leftover_password(self):
        c = self.new(NETLIVE_AUTH="off", NETLIVE_PASSWORD="ancien-mot-de-passe")
        self.assertEqual(c["auth"], {"mode": "open", "hash": ""})
        self.assertTrue(c["setup"])

    def test_older_installation_is_taken_over_from_its_environment(self):
        c = self.new(NETLIVE_AUTH="off", GATEWAY_IP="192.168.1.1", ADGUARD_URL="http://192.168.1.2", ADGUARD_USER="u", ADGUARD_PASSWORD="p", CAMERAS="192.168.1.60, 192.168.1.62")
        self.assertTrue(c["setup"]); self.assertEqual(c["auth"]["mode"], "open"); self.assertEqual(c["syslog"]["senders"], ["192.168.1.1"])
        self.assertTrue(c["adguard"]["enabled"]); self.assertTrue(c["devices"]["192.168.1.60"]["lan"])

    def test_damaged_file_is_set_aside(self):
        open(self.p, "w").close(); os.truncate(self.p, 3); c = self.new()
        self.assertFalse(c["setup"]); self.assertTrue(os.path.exists(self.p + ".bad")); self.assertEqual(c["auth"]["mode"], "")

    def test_syslog_defaults_to_the_gateway(self):
        c = self.new(); self.assertEqual(c.senders(), []); c.update({"unifi": {"url": "https://192.168.1.1:443", "key": "k"}})
        self.assertEqual(c.senders(), ["192.168.1.1"]); c.update({"syslog": {"senders": ["10.0.0.1"]}}); self.assertEqual(c.senders(), ["192.168.1.1", "10.0.0.1"])


if __name__ == "__main__": unittest.main()
