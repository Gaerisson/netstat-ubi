"""La démonstration sert aussi de banc d'essai visuel : ses mesures doivent bouger comme celles d'un vrai réseau."""
import time, unittest
from app.apps import app_of
from app.usage import Meter
from demo import fake


class Demo(unittest.TestCase):
    def test_client_counters_follow_the_displayed_rate(self):
        net, m, t = fake.Net(), Meter(), time.time()
        read = lambda t: [{"id": c["mac"], "wired": c["is_wired"], "rx": c.get("wired-tx_bytes", c.get("tx_bytes")), "tx": c.get("wired-rx_bytes", c.get("rx_bytes")), "uptime": c["uptime"]}
                          for c in net.clients(t)]
        self.assertEqual(m.feed(read(t), t), [])
        got = {i: (rx, tx) for i, rx, tx in m.feed(read(t + 60), t + 60)}
        rate = next(net.clients(t + 60))["wired-tx_bytes-r"]
        self.assertTrue(.5 * rate * 60 < got[fake.MAC(1, 0)][0] < 1.5 * rate * 60)

    def test_most_sites_are_known_apps(self):
        known = [s for s in fake.SITES if app_of(s)]
        self.assertGreater(len(set(map(app_of, known))), 12)
        self.assertLess(len(known), len(fake.SITES))        # il reste du trafic non reconnu, comme en vrai
        self.assertTrue(all(a.startswith("203.0.113.") for a in fake.ADDR.values()))
        self.assertEqual(len(set(fake.ADDR.values())), len(fake.SITES))
