import unittest
from app.apps import APPS, TALKS, app_of, talk


class Apps(unittest.TestCase):
    def test_domain_and_its_subdomains_only(self):
        self.assertEqual(app_of("r4---sn-abc.googlevideo.com"), "youtube")
        self.assertEqual(app_of("GOOGLE.com."), "google")
        self.assertEqual(app_of("notgoogle.com"), "")
        self.assertEqual(app_of(""), ""); self.assertEqual(app_of(None), "")

    def test_most_precise_domain_wins(self):
        self.assertEqual(app_of("meet.google.com"), "meet")
        self.assertEqual(app_of("teams.microsoft.com"), "teams")
        self.assertEqual(app_of("fe3.delivery.mp.microsoft.com"), "windows")

    def test_talk_uses_port_then_application(self):
        self.assertEqual(talk(443, "TCP"), "web")
        self.assertEqual(talk(443, "UDP", "netflix"), "media")
        self.assertEqual(talk(443, "TCP", "steam"), "game")
        self.assertEqual(talk(993, "TCP", "google"), "mail")
        self.assertEqual(talk(51820, "UDP"), "vpn")
        self.assertEqual(talk(40000, "UDP", "discord"), "call")
        self.assertEqual(talk(40000, "UDP"), "other"); self.assertEqual(talk(None), "other")

    def test_home_gear_and_everyday_services_are_named(self):
        for dom, app in (("api-e.ecoflow.com", "ecoflow"), ("app2.govee.com", "govee"), ("0.pool.ntp.org", "ntp"),
                         ("r3.o.lencr.org", "letsencrypt"), ("relay-1234.net.anydesk.com", "anydesk"), ("hf.co", "huggingface"),
                         ("www.bing.com", "bing"), ("ha101-1.overkiz.com", "somfy"), ("img.woopic.com", "orange"), ("iot-dc.heytapmobile.com", "oppo")):
            self.assertEqual(app_of(dom), app, dom)

    def test_table_is_complete(self):
        for name, cat, color in APPS.values():
            self.assertTrue(name and cat); self.assertRegex(color, "^[0-9a-f]{6}$")
        self.assertEqual({talk(p) for p in range(65536)} - set(TALKS), set())
