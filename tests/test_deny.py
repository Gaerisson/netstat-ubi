"""Liste noire d'adresses : posée sur une passerelle inventée, relue, retirée, rafraîchie."""
import json, os, unittest
from app.actions import Refus
from tests import test_actions as base
from tests.test_actions import Pass as _Pass

IP, NET, IP6 = "5.6.7.8", "45.9.148.0/24", "2a00:1450::/32"


class Noire(_Pass):
    def setUp(self):
        super().setUp()
        self.lists = {"feodo": ["1.2.3.4", "45.9.148.7"], "drop4": [NET, "77.90.0.0/16"], "drop6": [IP6]}
        self.act.feeds = lambda: self.lists

    def put(self, ips=(), lists=(), **k):
        return self.do("deny.set", ips=[{"ip": x, "note": ""} for x in ips], lists=list(lists), **k)

    def bad(self, why, ips=(), lists=()):
        self.no(why, "deny.set", ips=[{"ip": x, "note": ""} for x in ips], lists=list(lists))

    def rules(self): return [p for p in self.gw.policies if p["name"].startswith("NetStat liste noire")]
    def pairs(self): return sorted((p["source"]["zoneId"], p["destination"]["zoneId"]) for p in self.rules())
    def held(self, v=4): return sorted(i["value"] for l in self.gw.matching if l["type"] == f"IPV{v}_ADDRESSES" for i in l["items"])

    def test_bloque_dans_les_deux_sens(self):
        self.gw.zones.append({"id": "z-gw", "name": "Gateway", "networkIds": []})
        e = self.put([IP])
        self.assertEqual((e["state"], self.held()), ("ok", [IP]))
        self.assertEqual(self.pairs(), [("z-in", "z-out"), ("z-iot", "z-out"), ("z-out", "z-gw"), ("z-out", "z-in"), ("z-out", "z-iot")])
        i = self.gw.matching[0]["id"]
        for p in self.rules():
            out = p["destination"]["zoneId"] == "z-out"
            self.assertEqual((p["action"]["type"], p["enabled"], p["loggingEnabled"], p["ipProtocolScope"]["ipVersion"]), ("BLOCK", True, True, "IPV4"))
            self.assertEqual(p["destination" if out else "source"]["trafficFilter"]["ipAddressFilter"], {"type": "TRAFFIC_MATCHING_LIST", "trafficMatchingListId": i, "matchOpposite": False})
            self.assertNotIn("trafficFilter", p["source" if out else "destination"])
            self.assertEqual(p.get("connectionStateFilter"), None if out else ["NEW", "INVALID"])

    def test_passe_avant_les_autres_regles(self):
        self.do("rule.add", action="block", way="out", what="ip", value="9.9.9.9", word="9.9.9.9")
        self.put([IP])
        first = self.gw.order["z-in", "z-out"][0]
        self.assertIn(first, [p["id"] for p in self.rules()])

    def test_listes_connues_reunies_sans_doublon(self):
        e = self.put([IP], ["feodo", "drop4", "drop6"])
        self.assertEqual(e["state"], "ok")
        self.assertEqual(self.held(), sorted(["1.2.3.4", NET, IP, "77.90.0.0/16"]))         # 45.9.148.7 est déjà dans son bloc
        self.assertEqual((self.held(6), len(self.rules())), ([IP6], 8))
        self.assertEqual((e["after"]["deny_n"], e["after"]["deny_lists"]), (5, "feodo, drop4, drop6"))

    def test_refuse_ce_qui_couperait_la_maison(self):
        for x in ("192.168.1.4", "127.0.0.1", "192.0.2.10", "0.0.0.0/0", "224.0.0.1", "192.0.0.0/8", "fe80::1", "8.0.0.0/7", "2000::/8", "100.64.3.1"):
            self.bad("denyip", [x])
        self.bad("ip", ["bonjour"])
        self.bad("denylist", [], ["inconnue"])
        self.no("ip", "deny.set", ips="5.6.7.8", lists=[])
        self.no("ip", "deny.set", ips=["5.6.7.8"], lists=[])

    def test_rien_a_faire(self):
        self.bad("same")
        self.put([IP])
        self.bad("same", [IP])

    def test_une_note_change_sans_toucher_la_passerelle(self):
        self.put([IP])
        n = len(self.gw.writes)
        self.assertEqual(self.do("deny.set", ips=[{"ip": IP, "note": "Scan"}], lists=[])["state"], "ok")
        self.assertEqual((len(self.gw.writes), self.act.deny()["ips"]), (n, [{"ip": IP, "note": "Scan"}]))

    def test_adresse_de_celui_qui_demande(self):
        with self.assertRaises(Refus) as x:
            self.put(["5.6.7.0/24"], who="5.6.7.8")
        self.assertEqual(x.exception.motif, "word")
        self.assertEqual(self.put(["5.6.7.0/24"], who="5.6.7.8", word="5.6.7.8")["state"], "ok")

    def test_adresse_vitale(self):
        self.vital[IP] = "DNS"
        with self.assertRaises(Refus):
            self.put([IP])
        self.assertEqual(self.put([IP], word=IP)["state"], "ok")

    def test_liste_pas_encore_chargee(self):
        self.lists = {}
        self.bad("feed", [], ["feodo"])

    def test_une_liste_connue_ne_coupe_ni_le_prive_ni_le_vital(self):
        self.vital["1.2.3.4"] = "DNS"
        self.lists["feodo"] += ["10.0.0.3", "0.0.0.0/0", "n'importe quoi"]
        self.put([], ["feodo"])
        self.assertEqual(self.held(), ["45.9.148.7"])

    def test_retrait_complet(self):
        self.put([IP], ["drop6"])
        e = self.put()
        self.assertEqual((e["state"], self.rules(), self.gw.matching, self.act.deny()["ips"]), ("ok", [], [], []))
        dele = [u for m, u, b in self.gw.writes if m == "DELETE"]
        self.assertIn("policies", dele[0]); self.assertIn("traffic-matching-lists", dele[-1])

    def test_changer_ne_recree_pas_les_regles(self):
        self.put([IP]); ids = [p["id"] for p in self.rules()]
        self.put([IP, "9.9.9.9"])
        self.assertEqual(([p["id"] for p in self.rules()], self.held()), (ids, [IP, "9.9.9.9"]))

    def test_annuler_revient_a_la_liste_d_avant(self):
        self.put([IP]); e = self.put(["9.9.9.9"])
        p = self.act.undo(e["id"], "x"); self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok")
        self.assertEqual((self.held(), [x["ip"] for x in self.act.deny()["ips"]]), ([IP], [IP]))

    def test_annuler_la_premiere_fois_enleve_tout(self):
        e = self.put([IP]); p = self.act.undo(e["id"], "x"); self.act.do(p["token"], "", "x")
        self.assertEqual((self.rules(), self.gw.matching), ([], []))

    def test_ne_touche_a_rien_d_autre(self):
        self.gw.matching.append({"id": "mine", "type": "PORTS", "name": "NetStat liste noire IPv4", "items": []})
        self.gw.policies.append({"id": "p1", "name": "NetStat liste blanche", "enabled": True, "action": {"type": "ALLOW"}, "source": {"zoneId": "z-in"}, "destination": {"zoneId": "z-out"}, "metadata": {"origin": "USER_DEFINED"}})
        self.put([IP]); self.put()
        self.assertEqual(([l["id"] for l in self.gw.matching], [p["id"] for p in self.gw.policies]), (["mine"], ["p1"]))

    def test_regle_oubliee_par_la_passerelle(self):
        self.gw.ignore = ("connectionStateFilter",)
        e = self.put([IP]); self.assertEqual((e["state"], e["why"], e["undo"]), ("failed", "partial", True))
        self.gw.ignore = ()
        self.assertEqual(self.act.deny()["left"], 2)
        self.assertEqual(self.put([IP])["state"], "ok"); self.assertEqual(self.act.deny()["left"], 0)

    def test_ordre_non_retenu(self):
        self.do("rule.add", action="block", way="out", what="ip", value="9.9.9.9", word="9.9.9.9")
        self.gw.ignore = ("order",)
        self.assertEqual(self.put([IP])["why"], "partial")

    def test_vue(self):
        d = self.act.deny(); self.assertEqual((d["ips"], d["lists"], d["left"], d["n"]), ([], [], 0, 0))
        self.assertEqual({x["id"]: x["n"] for x in d["feeds"]}, {"feodo": 2, "drop4": 2, "drop6": 1})
        self.put([IP], ["feodo"]); d = self.act.deny(); self.assertEqual((d["n"], d["lists"], d["left"], d["at"]), (3, ["feodo"], 0, 1000.))
        self.gw.policies.clear(); self.assertGreater(self.act.deny()["left"], 0)

    def test_survit_au_redemarrage(self):
        self.put([IP], ["feodo"]); a = self.new(); a.feeds = lambda: self.lists
        self.assertEqual((a.deny()["ips"], a.deny()["lists"]), ([{"ip": IP, "note": ""}], ["feodo"]))

    # rafraîchissement

    def later(self, h=13): self.t += h * 3600; n = len(self.gw.writes); self.act.tick(); return self.gw.writes[n:]

    def test_la_liste_se_rafraichit_seule(self):
        self.put([IP], ["feodo"]); self.lists["feodo"] = ["1.2.3.5"]
        self.assertEqual(self.later(1), []); w = self.later()
        self.assertEqual([m for m, u, b in w], ["PUT"]); self.assertEqual(self.held(), ["1.2.3.5", IP]); self.assertEqual(self.act.deny()["at"], self.t)

    def test_rien_n_est_ecrit_sans_changement(self):
        self.put([IP], ["feodo"]); self.assertEqual(self.later(), [])

    def test_adresses_a_la_main_seules_pas_de_passage(self):
        self.put([IP]); self.gw.matching[0]["items"] = []; self.assertEqual(self.later(), [])

    def test_source_vide_garde_la_liste(self):
        self.put([], ["feodo"]); self.lists = {}
        self.assertEqual((self.later(), self.act.deny()["err"]), ([], "feed")); self.assertEqual(self.held(), ["1.2.3.4", "45.9.148.7"])

    def test_actions_eteintes_rien_n_est_ecrit(self):
        self.put([], ["feodo"]); self.lists["feodo"] = ["1.2.3.5"]; self.on = False
        self.assertEqual((self.later(), self.act.d["deny"]["err"]), ([], "off"))

    def test_retiree_ailleurs_n_est_pas_recreee(self):
        self.put([], ["feodo"]); self.gw.policies.clear(); self.gw.matching.clear(); self.lists["feodo"] = ["1.2.3.5"]
        self.assertEqual(self.later(), []); self.assertEqual((self.gw.matching, self.act.deny()["err"]), ([], "gone"))


if __name__ == "__main__":
    unittest.main()
