"""Plan d'adressage : plages nommées, état de chaque appareil, adresses libres."""
import copy
import os
import tempfile
import unittest

from app.config import Bad, Config
from app.plan import review

A, B, C, D = ("02:00:00:00:00:0" + x for x in "1234")


def row(mac, ip="", fixed="", online=True):
    return {"mac": mac, "name": mac[-2:], "ip": ip, "fixed": fixed, "online": online}


def view(*rows, taken=()):
    return {"nets": [{"id": "n1", "name": "Maison", "subnet": "192.0.2.0/24", "gw": "192.0.2.1", "on": True, "start": "192.0.2.100", "stop": "192.0.2.200", "rows": list(rows)},
                     {"id": "n2", "name": "Invités", "subnet": "198.51.100.0/24", "gw": "198.51.100.1", "on": True, "start": "", "stop": "", "rows": []}],
            "taken": list(taken), "blocked": [], "conflicts": []}


def plan(ok=None, **kw):
    r = {"srv": {"name": "Serveurs", "from": "192.0.2.10", "to": "192.0.2.14", "types": ["server", "nas"]},
         "cam": {"name": "Caméras", "from": "192.0.2.20", "to": "192.0.2.29", "types": ["camera"]}, **kw}
    return {"ranges": r, "ok": ok or {}}


class Etats(unittest.TestCase):
    def one(self, r, types, p=None):
        return review(view(r), p or plan(), types)["nets"][0]["rows"][0]["plan"]

    def test_conforme(self):
        self.assertEqual(self.one(row(A, "192.0.2.11"), {A: "nas"}), {"st": "ok", "in": "srv", "to": "", "free": "", "hand": False})

    def test_hors_plan_propose_la_premiere_adresse_libre(self):
        v = review(view(row(A, "192.0.2.50"), row(B, "192.0.2.20"), taken=["192.0.2.21"]), plan(), {A: "camera", B: "camera"})
        self.assertEqual(v["nets"][0]["rows"][0]["plan"], {"st": "out", "in": "", "to": "cam", "free": "192.0.2.22"})

    def test_mauvaise_plage(self):
        self.assertEqual(self.one(row(A, "192.0.2.11"), {A: "camera"})["st"], "out")

    def test_type_inconnu_ou_attendu_nulle_part(self):
        self.assertEqual(self.one(row(A, "192.0.2.11"), {})["st"], "ask")
        self.assertEqual(self.one(row(A, "192.0.2.50"), {A: "tv"}), {"st": "ask", "in": "", "to": "", "free": ""})

    def test_plage_sans_type_accepte_tout(self):
        self.assertEqual(self.one(row(A, "192.0.2.60"), {}, plan(div={"name": "Divers", "from": "192.0.2.60", "to": "192.0.2.69", "types": []}))["st"], "ok")

    def test_dns_et_proxy_vont_avec_les_serveurs_sauf_plage_a_eux(self):
        for k in ("dns", "proxy"):
            self.assertEqual(self.one(row(A, "192.0.2.10"), {A: k})["st"], "ok")
        p = plan(dns={"name": "DNS", "from": "192.0.2.40", "to": "192.0.2.41", "types": ["dns"]})
        got = self.one(row(A, "192.0.2.10"), {A: "dns"}, p)
        self.assertEqual((got["st"], got["to"]), ("out", "dns"))

    def test_validation_limitee_a_la_plage(self):
        ok = plan({A: {"in": "srv"}, B: {"in": "-"}})
        self.assertEqual(self.one(row(A, "192.0.2.11"), {A: "camera"}, ok), {"st": "ok", "in": "srv", "to": "", "free": "", "hand": True})
        self.assertEqual(self.one(row(A, "192.0.2.50"), {A: "camera"}, ok)["st"], "out")
        self.assertEqual(self.one(row(B, "192.0.2.50"), {B: "tv"}, ok)["st"], "ok")

    def test_la_reservation_prime_sur_le_bail(self):
        self.assertEqual(self.one(row(A, "192.0.2.150", "192.0.2.11"), {A: "server"})["st"], "ok")

    def test_plage_pleine(self):
        v = review(view(row(A, "192.0.2.50"), taken=[f"192.0.2.{i}" for i in range(10, 15)]), plan(), {A: "nas"})
        self.assertEqual(v["nets"][0]["rows"][0]["plan"]["free"], "")
        self.assertEqual(v["nets"][0]["ranges"][0]["left"], 0)


class Plages(unittest.TestCase):
    def test_occupation_et_reseau(self):
        n = review(view(row(A, "192.0.2.11"), taken=["192.0.2.11", "192.0.2.12"]), plan(), {A: "nas"})["nets"]
        self.assertEqual(n[0]["ranges"][0], {"id": "srv", "name": "Serveurs", "from": "192.0.2.10", "to": "192.0.2.14", "types": ["server", "nas"], "size": 5, "left": 3,
                                             "free": ["192.0.2.10", "192.0.2.13", "192.0.2.14"], "dev": 1})
        self.assertEqual(n[1]["ranges"], [])

    def test_sans_plage_aucun_etat(self):
        v = review(view(row(A, "192.0.2.11")), {"ranges": {}, "ok": {}}, {})
        self.assertIsNone(v["nets"][0]["rows"][0]["plan"])

    def test_adresses_impossibles_jamais_proposees(self):
        p = plan(bas={"name": "Bas", "from": "192.0.2.0", "to": "192.0.2.3", "types": []})
        r = next(r for r in review(view(), p, {})["nets"][0]["ranges"] if r["id"] == "bas")
        self.assertEqual(r["free"], ["192.0.2.2", "192.0.2.3"])

    def test_vue_dorigine_intacte(self):
        v = view(row(A, "192.0.2.11"))
        old = copy.deepcopy(v)
        review(v, plan(), {})
        self.assertEqual(v, old)


class Reglage(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.conf = Config(os.path.join(d.name, "config.json"))
        self.conf.update({"plan": {"ranges": plan()["ranges"]}})

    def test_enregistre_et_retire(self):
        self.conf.update({"plan": {"ranges": {"cam": None}, "ok": {A: {"in": "srv"}}}})
        self.assertEqual((list(self.conf["plan"]["ranges"]), self.conf["plan"]["ok"]), (["srv"], {A: {"in": "srv"}}))

    def test_plage_retiree_emporte_ses_validations(self):
        self.conf.update({"plan": {"ok": {A: {"in": "srv"}, B: {"in": "-"}}}})
        self.conf.update({"plan": {"ranges": {"srv": None}}})
        self.assertEqual(self.conf["plan"]["ok"], {B: {"in": "-"}})

    def test_refus(self):
        for bad, why in (({"from": "192.0.2.40", "to": "192.0.2.30"}, "reversed"), ({"from": "192.0.2.25", "to": "192.0.2.35"}, "overlap"), ({"from": "192.0.2.40", "to": "198.51.100.9"}, "reversed"),
                         ({"from": "192.0.2.40"}, "reversed"), ({"from": "::1", "to": "::9"}, "invalid"), ({"from": "192.0.2.40", "to": "192.0.2.41", "name": ""}, "invalid")):
            with self.assertRaises(Bad) as x:
                self.conf.update({"plan": {"ranges": {"x": {"name": "X", "types": [], **bad}}}})
            self.assertEqual(x.exception.args[0], why, bad)
            self.assertNotIn("x", self.conf["plan"]["ranges"])


if __name__ == "__main__":
    unittest.main()
