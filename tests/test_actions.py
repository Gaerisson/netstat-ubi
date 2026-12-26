"""Actions sur la passerelle : tout se passe sur une passerelle inventée, à état, dans la mémoire."""
import json, os, tempfile, unittest
from app.actions import Actions, Gate, Lock, Refus, dhcp_view, ports_view
from app.config import Bad, Config
from app.net import HttpError
from demo.gateway import Gateway


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.conf = Config(os.path.join(self.dir.name, "config.json"))
        self.t = 1000.


class Reglages(Base):
    def test_eteint_par_defaut(self):
        self.assertEqual(self.conf.public()["actions"], {"enabled": False, "key": False, "code": False})

    def test_ni_cle_ni_code_ne_ressortent(self):
        self.conf.set_code("azerty12")
        self.conf.update({"actions": {"key": "cle-ecriture", "enabled": True}})
        self.assertEqual(self.conf.public()["actions"], {"enabled": True, "key": True, "code": True})
        self.assertNotIn("cle-ecriture", str(self.conf.public()))
        with open(self.conf.path, encoding="utf8") as f:
            self.assertNotIn("azerty12", f.read())

    def test_le_code_ne_passe_pas_par_les_reglages(self):
        with self.assertRaises(Bad):
            self.conf.update({"actions": {"code": "x"}})

    def test_la_cle_d_ecriture_ne_suit_pas_un_changement_d_adresse(self):
        self.conf.update({"unifi": {"url": "https://192.0.2.1"}, "actions": {"key": "k", "enabled": True}})
        self.conf.update({"unifi": {"url": "https://192.0.2.9"}})
        self.assertEqual((self.conf["actions"]["key"], self.conf["actions"]["enabled"]), ("", False))

    def test_code_trop_court_refuse(self):
        for c in ("12345", None, "x" * 65):
            with self.assertRaises(Bad):
                self.conf.set_code(c)

    def test_tout_effacer(self):
        self.conf.set_code("azerty12")
        self.conf.update({"actions": {"key": "k", "enabled": True}})
        self.conf.drop_actions()
        self.assertEqual(self.conf.public()["actions"], {"enabled": False, "key": False, "code": False})


class Verrou(Base):
    def setUp(self):
        super().setUp()
        self.conf.set_code("azerty12")
        self.lock = Lock(self.conf, clock=lambda: self.t)

    def test_dix_minutes(self):
        s, tok = self.lock.unlock("192.0.2.9", "azerty12")
        self.assertEqual((s, self.lock.left(tok)), (200, 600))
        self.t += 599
        self.assertEqual(self.lock.left(tok), 1)
        self.t += 1
        self.assertEqual(self.lock.left(tok), 0)

    def test_mauvais_code_puis_trop_d_essais(self):
        self.assertEqual([self.lock.unlock("192.0.2.9", "faux")[0] for _ in range(6)], [403] * 5 + [429])
        self.assertEqual(self.lock.unlock("192.0.2.9", "azerty12"), (429, ""))

    def test_les_essais_sont_aussi_limites_toutes_adresses_confondues(self):
        l = [self.lock.unlock(f"2001:db8::{i}", "faux")[0] for i in range(41)]
        self.assertEqual((l[39], l[40]), (403, 429))

    def test_changer_le_code_referme_tout(self):
        tok = self.lock.unlock("192.0.2.9", "azerty12")[1]
        self.lock.set("nouveau-code")
        self.assertEqual(self.lock.left(tok), 0)

    def test_refermer(self):
        tok = self.lock.unlock("192.0.2.9", "azerty12")[1]
        self.lock.close(tok)
        self.assertEqual(self.lock.left(tok), 0)
        self.assertEqual(self.lock.left(None), 0)



A, B, C = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"
GW, SW, AP = "02:00:00:00:01:01", "02:00:00:00:01:02", "02:00:00:00:01:03"
RULE = {"name": "Site", "enabled": True, "pfwd_interface": "wan", "src": "any", "dst_port": "443", "fwd": "192.0.2.20", "fwd_port": "443", "proto": "tcp", "log": False, "champ_inconnu": "gardé"}


class Fil:
    """Transport : la passerelle inventée derrière la même porte que le vrai client."""
    def __init__(self, gw):
        self.gw, self.fail, self.after = gw, None, None

    def send(self, method, path, body=None, headers=None):
        if method != "GET" and self.fail:
            raise self.fail
        s, d = self.gw.handle(method, path, body)
        if method != "GET" and self.after:
            raise self.after
        if s != 200:
            raise HttpError(s)
        return json.dumps(d).encode()


class Pass(Base):
    def setUp(self):
        super().setUp()
        self.stas = [{"mac": A, "ip": "192.0.2.10", "name": "Poste"}, {"mac": B, "ip": "192.0.2.20", "name": "NAS"}]
        self.devs = [{"mac": GW, "type": "udm", "name": "Passerelle", "ip": "203.0.113.200", "port_table": []},
                     {"mac": SW, "type": "usw", "name": "Switch", "ip": "192.0.2.5", "uplink": {"uplink_mac": GW, "uplink_remote_port": 5, "port_idx": 1},
                      "port_table": [{"port_idx": 1, "port_poe": True, "poe_power": "0", "up": True}, {"port_idx": 2, "port_poe": True, "poe_power": "6.1", "up": True},
                                     {"port_idx": 3, "port_poe": True, "poe_power": "4.0", "up": True}, {"port_idx": 4, "up": True}]},
                     {"mac": AP, "type": "uap", "name": "Borne", "ip": "192.0.2.6", "uplink": {"uplink_mac": SW, "uplink_remote_port": 2}, "port_table": []}]
        self.gw = Gateway([{"mac": A, "name": "Poste"}, {"mac": B, "name": "NAS", "use_fixedip": True, "fixed_ip": "192.0.2.20", "network_id": "n1"}, {"mac": C}], [RULE], self.devs,
                          base=lambda p: {"meta": {"rc": "ok"}, "data": self.stas if p.endswith("/sta") else []})
        self.fil, self.on, self.vital = Fil(self.gw), True, {"192.0.2.20": "DNS"}
        self.act = self.new()

    def new(self):
        def gate(force=False):
            if not (self.on or force):
                raise Refus("off")
            return Gate(self.fil, "default")
        return Actions(os.path.join(self.dir.name, "actions.json"), gate, lambda: self.vital, clock=lambda: self.t, wait=0)

    def do(self, kind, who="192.0.2.99", word="", **a):
        p = self.act.plan(kind, a, who)
        return self.act.do(p["token"], word, who)

    def no(self, motif, kind, who="192.0.2.99", **a):
        n = len(self.gw.writes)
        with self.assertRaises(Refus) as x:
            self.act.plan(kind, a, who)
        self.assertEqual((x.exception.motif, len(self.gw.writes)), (motif, n))

    def rule(self, port):
        return next((r for r in self.gw.rest["portforward"] if r["dst_port"] == port), None)


class Dhcp(Pass):
    def test_l_apercu_n_ecrit_rien(self):
        p = self.act.plan("dhcp.set", {"mac": A, "ip": "192.0.2.50"}, "192.0.2.99")
        self.assertEqual((p["before"], p["after"], self.gw.writes), ({"ip": ""}, {"ip": "192.0.2.50"}, []))
        self.assertIn("renew", [w[0] for w in p["warn"]])

    def test_reserver_relire_journal_annuler(self):
        e = self.do("dhcp.set", mac=A, ip="192.0.2.50")
        u = self.gw.user(A)
        self.assertEqual((e["state"], u["use_fixedip"], u["fixed_ip"], u["network_id"], u["name"]), ("ok", True, "192.0.2.50", "n1", "Poste"))
        p = self.act.undo(e["id"], "192.0.2.99")
        self.assertEqual(self.act.do(p["token"], "", "192.0.2.99")["state"], "ok")
        self.assertFalse(self.gw.user(A)["use_fixedip"])

    def test_modifier_puis_annuler_rend_l_ancienne_adresse(self):
        e = self.do("dhcp.set", mac=B, ip="192.0.2.60")
        self.act.do(self.act.undo(e["id"], "")["token"], "", "")
        self.assertEqual(self.gw.user(B)["fixed_ip"], "192.0.2.20")

    def test_appareil_inconnu_de_la_passerelle(self):
        mac = "02:00:00:00:00:0f"
        self.assertEqual(self.do("dhcp.set", mac=mac, ip="192.0.2.51")["state"], "ok")
        self.assertEqual(self.gw.user(mac)["fixed_ip"], "192.0.2.51")

    def test_adresses_refusees(self):
        for motif, ip in (("ip", "x"), ("ip", "192.0.2.300"), ("net", "198.51.100.4"), ("gateway", "192.0.2.1"), ("net", "192.0.2.127"), ("net", "192.0.2.0"), ("used", "192.0.2.5"), ("same", "192.0.2.20")):
            self.no(motif, "dhcp.set", mac=B, ip=ip)
        self.no("reserved", "dhcp.set", mac=A, ip="192.0.2.20")
        self.no("used", "dhcp.set", mac=C, ip="192.0.2.10")
        self.no("mac", "dhcp.set", mac="zz", ip="192.0.2.50")

    def test_etat_change_entre_apercu_et_validation(self):
        p = self.act.plan("dhcp.set", {"mac": A, "ip": "192.0.2.50"}, "")
        self.gw.user(A).update(use_fixedip=True, fixed_ip="192.0.2.77")
        with self.assertRaises(Refus) as x:
            self.act.do(p["token"], "", "")
        self.assertEqual((x.exception.motif, self.gw.writes), ("changed", []))

    def test_un_apercu_ne_sert_qu_une_fois_et_deux_minutes(self):
        p = self.act.plan("dhcp.set", {"mac": A, "ip": "192.0.2.50"}, "")
        self.act.do(p["token"], "", "")
        q = self.act.plan("dhcp.free", {"mac": A}, "")
        self.t += 121
        for tok in (p["token"], q["token"], "", None):
            with self.assertRaises(Refus) as x:
                self.act.do(tok, "", "")
            self.assertEqual(x.exception.motif, "stale")

    def test_nom(self):
        e = self.do("name", mac=A, name="Atelier")
        self.assertEqual((e["state"], self.gw.user(A)["name"]), ("ok", "Atelier"))
        self.no("same", "name", mac=A, name="Atelier")
        self.no("name", "name", mac=A, name="x" * 65)
        self.no("name", "name", mac=A, name="a\nb")


class Resultats(Pass):
    def test_refus_de_la_passerelle(self):
        self.fil.fail = HttpError(403)
        e = self.do("dhcp.set", mac=A, ip="192.0.2.50")
        self.assertEqual((e["state"], e["why"], e["undo"]), ("failed", "auth", False))

    def test_sans_reponse_mais_fait(self):
        self.fil.after = TimeoutError()
        self.assertEqual(self.do("dhcp.set", mac=A, ip="192.0.2.50")["state"], "ok")

    def test_sans_reponse_et_rien_de_visible(self):
        self.fil.fail = TimeoutError()
        self.assertEqual(self.do("dhcp.set", mac=A, ip="192.0.2.50")["state"], "unknown")

    def test_accepte_mais_sans_effet(self):
        self.gw.ignore = ("fixed_ip",)
        self.assertEqual(self.do("dhcp.set", mac=A, ip="192.0.2.50")["state"], "unseen")

    def test_reponse_inattendue(self):
        self.gw.handle = lambda *a: (200, {"autre": 1})
        with self.assertRaises(Refus) as x:
            self.act.plan("dhcp.set", {"mac": A, "ip": "192.0.2.50"}, "")
        self.assertEqual(x.exception.motif, "unexpected")

    def test_eteint(self):
        self.on = False
        self.no("off", "dhcp.free", mac=B)

    def test_actions_inventees(self):
        for k in ("port.restore", "x", None, "port", []):
            self.no("kind", k)

    def test_journal_garde_apres_redemarrage(self):
        e = self.do("dhcp.set", who="192.0.2.77", mac=A, ip="192.0.2.50")
        l = self.new().log()
        self.assertEqual((l[0]["id"], l[0]["who"], l[0]["state"], l[0]["undo"]), (e["id"], "192.0.2.77", "ok", True))

    def test_journal_ecrit_avant_l_envoi(self):
        seen = []
        real = self.gw.handle
        def spy(m, p, b=None):
            if m != "GET":
                with open(os.path.join(self.dir.name, "actions.json"), encoding="utf8") as f:
                    seen.append(json.load(f)["log"][-1]["state"])
            return real(m, p, b)
        self.gw.handle = spy
        self.do("dhcp.free", mac=B)
        self.assertEqual(seen, ["pending"])


class Couper(Pass):
    def test_bloquer_et_annuler(self):
        e = self.do("block", mac=A)
        self.assertEqual((e["state"], A in self.gw.blocked), ("ok", True))
        self.act.do(self.act.undo(e["id"], "")["token"], "", "")
        self.assertNotIn(A, self.gw.blocked)

    def test_jamais_un_equipement_unifi(self):
        for m in (GW, SW, AP):
            self.no("gateway", "block", mac=m)

    def test_son_propre_appareil_ou_un_service_se_confirme(self):
        p = self.act.plan("block", {"mac": A}, "192.0.2.10")
        self.assertEqual((p["strong"], p["warn"][0][0]), ("192.0.2.10", "self"))
        with self.assertRaises(Refus) as x:
            self.act.do(p["token"], "non", "192.0.2.10")
        self.assertEqual((x.exception.motif, self.gw.writes), ("word", []))
        self.assertEqual(self.act.do(p["token"], "192.0.2.10", "192.0.2.10")["state"], "ok")
        self.assertEqual(self.act.plan("block", {"mac": B}, "")["warn"][0], ["vital", "DNS"])

    def test_poe(self):
        e = self.do("poe", mac=SW, port=3)
        self.assertEqual((e["state"], self.gw.writes[-1][2]), ("unseen", {"action": "POWER_CYCLE"}))
        self.assertFalse(e["undo"])
        self.no("uplink", "poe", mac=SW, port=1)
        self.no("nopoe", "poe", mac=SW, port=4)
        self.no("nopoe", "poe", mac=SW, port=44)
        self.no("nopoe", "poe", mac=A, port=1)
        self.assertEqual(self.act.plan("poe", {"mac": SW, "port": 2}, "")["strong"], "2")

    def test_poe_sans_api_officielle(self):
        self.gw.official = False
        self.do("poe", mac=SW, port=3)
        self.assertEqual(self.gw.writes[-1][2], {"cmd": "power-cycle", "mac": SW, "port_idx": 3})


OPEN = {"name": "Jeu", "proto": "udp", "port": "27000", "to": "192.0.2.10", "to_port": "", "source": "", "wan": "wan", "minutes": 0}


class Ports(Pass):
    def test_port_d_administration_sur_une_adresse_changeante(self):
        """Les deux risques sont dits : l'un ne cache pas l'autre."""
        p = self.act.plan("port.open", {**OPEN, "port": "22"}, "")
        self.assertEqual([w[0] for w in p["warn"]], ["admin", "any", "lease"])
        p = self.act.plan("port.open", {**OPEN, "to": "192.0.2.1"}, "")
        self.assertEqual([w[0] for w in p["warn"]], ["gateway", "any"])

    def test_ouvrir(self):
        p = self.act.plan("port.open", OPEN, "")
        self.assertEqual((p["strong"], [w[0] for w in p["warn"]]), ("", ["any", "lease"]))
        self.assertEqual(self.act.do(p["token"], "", "")["state"], "ok")
        r = self.rule("27000")
        self.assertEqual((r["fwd"], r["fwd_port"], r["proto"], r["src"], r["enabled"], r["pfwd_interface"]), ("192.0.2.10", "27000", "udp", "any", True, "wan"))

    def test_annuler_une_ouverture_la_retire(self):
        e = self.do("port.open", **OPEN)
        self.act.do(self.act.undo(e["id"], "")["token"], "", "")
        self.assertIsNone(self.rule("27000"))

    def test_source_limitee(self):
        self.do("port.open", **OPEN | {"source": "198.51.100.0/24"})
        r = self.rule("27000")
        self.assertEqual((r["src"], r["src_limiting_enabled"], r["src_limiting_type"]), ("198.51.100.0/24", True, "ip"))

    def test_source_non_retenue_l_ouverture_est_retiree(self):
        self.gw.ignore = ("src", "src_limiting_enabled")
        e = self.do("port.open", **OPEN | {"source": "198.51.100.7"})
        self.assertEqual((e["state"], e["why"]), ("failed", "source"))
        self.assertIsNone(self.rule("27000"))

    def test_saisies_refusees(self):
        for motif, d in (("port", {"port": "0"}), ("port", {"port": "70000"}), ("port", {"port": "9-3"}), ("port", {"port": "80,90"}), ("port", {"port": "10-20", "to_port": "30-35"}), ("ip", {"to": "abc"}),
                         ("net", {"to": "198.51.100.9"}), ("net", {"to": "192.0.2.127"}), ("source", {"source": "2001:db8::1"}), ("source", {"source": "0.0.0.0/0"}), ("proto", {"proto": "icmp"}),
                         ("name", {"name": ""}), ("minutes", {"minutes": -1}), ("minutes", {"minutes": 10 ** 9}), ("minutes", {"minutes": "x"}), ("wan", {"wan": "lan"})):
            with self.subTest(d):
                self.no(motif, "port.open", **OPEN | d)
        self.no("taken", "port.open", **OPEN | {"proto": "tcp_udp", "port": "400-500"})

    def test_administration_et_passerelle_se_confirment(self):
        for d, why in (({"port": "22"}, "admin"), ({"port": "20-25"}, "admin"), ({"port": "50022", "to_port": "22"}, "admin"), ({"to": "192.0.2.1"}, "gateway"), ({"to": "192.0.2.5"}, "gateway")):
            with self.subTest(d):
                p = self.act.plan("port.open", OPEN | {"proto": "tcp"} | d, "")
                self.assertEqual((p["strong"], p["warn"][0][0]), ((OPEN | d)["port"], why))

    def test_suspendre_et_reprendre_gardent_le_reste(self):
        i = self.rule("443")["_id"]
        self.assertEqual(self.do("port.pause", id=i)["state"], "ok")
        self.assertEqual((self.rule("443")["enabled"], self.rule("443")["champ_inconnu"]), (False, "gardé"))
        self.do("port.resume", id=i)
        self.assertTrue(self.rule("443")["enabled"])
        self.no("same", "port.resume", id=i)
        self.no("unknown", "port.pause", id="f" * 24)

    def test_fermer_puis_annuler_rend_la_meme_regle(self):
        old = {k: v for k, v in self.rule("443").items() if k != "_id"}
        e = self.do("port.close", id=self.rule("443")["_id"])
        self.assertIsNone(self.rule("443"))
        self.act.do(self.act.undo(e["id"], "")["token"], "", "")
        self.assertEqual({k: v for k, v in self.rule("443").items() if k != "_id"}, old)

    def test_format_de_regle_inconnu(self):
        self.gw.rest["portforward"][0].pop("fwd_port")
        self.no("unexpected", "port.open", **OPEN)


class Duree(Pass):
    def test_fermeture_a_l_heure_meme_apres_redemarrage_et_actions_eteintes(self):
        self.do("port.open", **OPEN | {"minutes": 60})
        self.act = self.new()
        self.on = False
        self.t += 3599
        self.act.tick()
        self.assertTrue(self.rule("27000"))
        self.assertEqual(self.act.pending(), 1)
        self.t += 2
        self.act.tick()
        self.assertIsNone(self.rule("27000"))
        self.assertEqual((self.act.pending(), self.act.log()[0]["auto"], self.act.log()[0]["state"]), (0, True, "ok"))

    def test_l_echeance_est_ecrite_avant_l_ouverture(self):
        self.fil.after = TimeoutError()
        real, seen = self.gw.handle, []
        def spy(m, p, b=None):
            if m == "POST":
                with open(os.path.join(self.dir.name, "actions.json"), encoding="utf8") as f:
                    seen.append(len(json.load(f)["expires"]))
            return real(m, p, b)
        self.gw.handle = spy
        self.do("port.open", **OPEN | {"minutes": 60})
        self.assertEqual((seen, self.act.pending()), ([1], 1))

    def test_ouverture_refusee_sans_echeance_restante(self):
        self.fil.fail = HttpError(400)
        self.do("port.open", **OPEN | {"minutes": 60})
        self.assertEqual(self.act.pending(), 0)

    def test_regle_modifiee_ailleurs_on_n_y_touche_pas(self):
        self.do("port.open", **OPEN | {"minutes": 60})
        self.rule("27000")["fwd"] = "192.0.2.20"
        self.t += 3601
        self.act.tick()
        self.assertTrue(self.rule("27000"))
        self.assertEqual((self.act.pending(), self.act.log()[0]["why"]), (0, "changed"))

    def test_panne_puis_nouvel_essai(self):
        self.do("port.open", **OPEN | {"minutes": 60})
        self.t += 3601
        self.fil.fail = OSError()
        self.act.tick()
        self.assertEqual((self.act.pending(), self.act.expires()[0]["err"]), (1, "unreachable"))
        self.fil.fail = None
        self.t += 61
        self.act.tick()
        self.assertIsNone(self.rule("27000"))

    def test_fermee_a_la_main_plus_d_echeance_puis_annulee_elle_revient_avec(self):
        self.do("port.open", **OPEN | {"minutes": 60})
        e = self.do("port.close", id=self.rule("27000")["_id"])
        self.assertEqual(self.act.pending(), 0)
        self.act.do(self.act.undo(e["id"], "")["token"], "", "")
        self.assertEqual(self.act.pending(), 1)
        self.t += 3601
        self.act.tick()
        self.assertIsNone(self.rule("27000"))


class Vues(Pass):
    def test_dhcp(self):
        self.stas.append({"mac": C, "ip": "192.0.2.20", "name": "Intrus"})
        v = dhcp_view(self.gw.rest["networkconf"], self.gw.rest["user"], self.stas, self.devs)
        n = v["nets"][0]
        self.assertEqual((len(v["nets"]), n["name"], n["gw"], n["start"], n["size"], n["used"], n["fixed"]), (2, "Maison", "192.0.2.1", "192.0.2.10", 90, 2, 1))
        self.assertEqual(n["free"][:2], ["192.0.2.11", "192.0.2.12"])
        self.assertEqual(v["conflicts"], [{"ip": "192.0.2.20", "macs": [B, C], "why": "twice"}])
        self.assertNotIn("ne-doit-jamais-sortir", json.dumps(v))

    def test_dhcp_bloques_et_places_libres(self):
        """Un appareil bloqué reste visible, même hors ligne ; une adresse réservée n'est pas libre, même inutilisée."""
        users = [{"mac": A, "name": "Coupé", "blocked": True}, {"mac": C, "name": "Absent", "use_fixedip": True, "fixed_ip": "192.0.2.30"}]
        v = dhcp_view(self.gw.rest["networkconf"], users, [{"mac": B, "ip": "192.0.2.20"}], [])
        self.assertEqual(v["blocked"], [{"mac": A, "name": "Coupé"}])
        self.assertEqual((v["nets"][0]["used"], v["nets"][0]["left"]), (1, 88))

    def test_ports_et_trafic(self):
        inbound = [{"src": "198.51.100.1", "cc": "FR", "p": 443, "pr": "TCP", "dst": "192.0.2.20", "b": 0, "n": 5, "t": 9}, {"src": "198.51.100.2", "cc": "DE", "p": 443, "pr": "TCP", "dst": "192.0.2.20", "b": 0, "n": 2, "t": 12},
                   {"src": "198.51.100.3", "cc": "DE", "p": 22, "pr": "TCP", "dst": "192.0.2.20", "b": 1, "n": 9, "t": 1}]
        r = ports_view(self.gw.rest["portforward"], inbound, [])[0]
        self.assertEqual((r["port"], r["to"], r["hits"], r["ips"], r["last"], r["cc"], r["on"], r["until"]), ("443", "192.0.2.20", 7, 2, 12, ["FR", "DE"], True, 0))

    def test_ports_vus_avant_redirection(self):
        """La passerelle note la connexion avant redirection : destination publique et port extérieur."""
        rules = [{"_id": "a", "name": "Bureau", "enabled": True, "log": True, "proto": "tcp", "dst_port": "16375", "fwd": "192.0.2.20", "fwd_port": "22"}, {"_id": "b", "name": "Jeu", "enabled": True, "proto": "udp", "dst_port": "27015", "fwd": "192.0.2.20", "fwd_port": "27015"}]
        x = {"src": "198.51.100.1", "cc": "FR", "p": 16375, "pr": "TCP", "dst": "203.0.113.9", "b": 0, "redir": 1, "n": 5, "t": 9}
        after = {**x, "p": 22, "dst": "192.0.2.20", "redir": 0}
        a, b = ports_view(rules, [x, after, {**x, "p": 22, "n": 40}], [])
        self.assertEqual((a["hits"], a["ips"], a["last"], a["logged"]), (5, 1, 9, True))
        self.assertEqual((b["hits"], b["logged"]), (0, False))


if __name__ == "__main__":
    unittest.main()
