"""Actions sur la passerelle : tout se passe sur une passerelle inventée, à état, dans la mémoire."""
import copy
import json, os, tempfile, unittest
from app.actions import Actions, Gate, Lock, Refus, dhcp_view, ports_view, syslog
from app.config import Bad, Config
from app.net import HttpError, words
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
            raise HttpError(s, text=words(json.dumps(d)))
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


class Syslog(Pass):
    """Envoi du journal vers NetStat réglé en un geste, sur une passerelle qui garde tout le reste tel quel."""
    TO = {"ip": "192.0.2.61", "port": 5514}
    NEED = {"firewall_default_policy", "security_detections", "triggers"}

    @property
    def row(self): return next(r for r in self.gw.settings if r["key"] == "rsyslogd")

    def test_reads_the_state(self):
        f = lambda **k: syslog([{"key": "mgmt"}, {"_id": "x", "key": "rsyslogd", "enabled": True, "this_controller": False, "ip": "192.0.2.61", "port": 514, "contents": []} | k])
        self.assertEqual(f()["server"], "192.0.2.61:514")
        self.assertEqual(f(this_controller=True)["server"], ""); self.assertEqual(f(enabled=False)["server"], ""); self.assertEqual(f(port="")["server"], "192.0.2.61:514")
        for bad in ({"_id": 3}, {"enabled": "oui"}, {"ip": 4}, {"port": [1]}):
            with self.assertRaises(Refus) as x: f(**bad)
            self.assertEqual(x.exception.motif, "unexpected")
        with self.assertRaises(Refus): syslog([{"key": "mgmt"}])

    def test_sets_checks_then_restores(self):
        was = dict(self.row)
        e = self.do("syslog.set", **self.TO); self.assertEqual((e["state"], e["why"]), ("ok", ""), e)
        r = self.row; self.assertEqual((r["enabled"], r["this_controller"], r["ip"], r["port"]), (True, False, "192.0.2.61", 5514))
        self.assertEqual(set(r["contents"]), {"device", "client", "admin_activity"} | self.NEED)
        m, path, body = self.gw.writes[-1]; self.assertEqual((m, path), ("PUT", f"/api/s/default/rest/setting/rsyslogd/{was['_id']}")); self.assertEqual(body["debug"], False)
        self.no("same", "syslog.set", **self.TO)
        p = self.act.undo(e["id"], "x"); self.assertIn(["syslog-stop", ""], p["warn"])
        self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok"); self.assertEqual(self.row, was)

    def test_another_server_is_never_replaced_silently(self):
        self.row.update(enabled=True, this_controller=False, ip="192.0.2.8", port=514)
        p = self.act.plan("syslog.set", self.TO, "x")
        self.assertIn(["syslog-other", "192.0.2.8:514"], p["warn"]); self.assertEqual(p["strong"], "192.0.2.8")
        with self.assertRaises(Refus): self.act.do(p["token"], "", "x")
        self.assertEqual(self.gw.writes, [])

    def test_refuses_what_makes_no_sense(self):
        for ip in ("203.0.113", "8.8.8.8", "127.0.0.1", "0.0.0.0", "169.254.1.1", "netstat", "", None, 4): self.no("ip", "syslog.set", ip=ip, port=5514)
        for port in (0, 65536, "5514", None, True, 1.5): self.no("port", "syslog.set", ip="192.0.2.61", port=port)
        self.no("kind", "syslog.restore", raw={})
        self.no("kind", "port.restore", raw={})

    def test_unknown_shape_stops_there(self):
        self.gw.settings = [r for r in self.gw.settings if r["key"] != "rsyslogd"]
        self.no("unexpected", "syslog.set", **self.TO)

    def test_without_a_known_list_of_events(self):
        del self.row["contents"]
        p = self.act.plan("syslog.set", self.TO, "x"); self.assertIn(["syslog-events", ""], p["warn"])
        self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok"); self.assertNotIn("contents", self.row)

    def test_missing_events_alone_are_added(self):
        self.row.update(enabled=True, this_controller=False, ip="192.0.2.61", port=5514)
        self.assertEqual(self.do("syslog.set", **self.TO)["state"], "ok"); self.assertLessEqual(self.NEED, set(self.row["contents"]))

    def test_a_gateway_that_forgets_is_seen(self):
        self.gw.ignore = ("ip",)
        self.assertEqual(self.do("syslog.set", **self.TO)["state"], "unseen")

    def test_nothing_secret_is_kept(self):
        self.do("syslog.set", **self.TO)
        self.assertNotIn("ne-doit-jamais-sortir", open(os.path.join(self.dir.name, "actions.json"), encoding="utf8").read())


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


    def test_note(self):
        e = self.do("note", mac=A, note="Onduleur\nbaie 2")
        self.assertEqual((e["state"], self.gw.user(A)["note"]), ("ok", "Onduleur\nbaie 2"))
        self.no("same", "note", mac=A, note="Onduleur\nbaie 2")
        self.no("note", "note", mac=A, note="x" * 501)
        self.no("note", "note", mac=A, note="a\0b")
        self.act.do(self.act.undo(e["id"], "")["token"], "", ""); self.assertEqual(self.gw.user(A).get("note") or "", "")


class Resultats(Pass):
    def test_refus_de_la_passerelle(self):
        self.fil.fail = HttpError(403)
        e = self.do("dhcp.set", mac=A, ip="192.0.2.50")
        self.assertEqual((e["state"], e["why"], e["undo"]), ("failed", "auth", False))

    def test_la_passerelle_dit_pourquoi(self):
        for said, why in (("api.err.FixedIpAlreadyUsedByClient", "held"), ("api.err.NoPermission", "readonly"), ("api.err.LoginRequired", "auth"), ("api.err.Inconnu", "http:400")):
            self.fil.fail = HttpError(400, said)
            e = self.do("dhcp.set", mac=A, ip="192.0.2.50")
            self.assertEqual((e["state"], e["why"]), ("failed", why))

    def test_qui_tient_l_adresse(self):
        for a, who in ({"mac": A, "ip": "192.0.2.20"}, "NAS"), ({"mac": C, "ip": "192.0.2.10"}, "Poste"), ({"mac": C, "ip": "192.0.2.5"}, "Switch"):
            with self.assertRaises(Refus) as x:
                self.act.plan("dhcp.set", a, "")
            self.assertEqual(x.exception.by, who)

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
        for motif, d in (("port", {"port": "0"}), ("port", {"port": "70000"}), ("port", {"port": "9-3"}), ("port", {"port": "80,80"}), ("port", {"port": "80,90,"}), ("port", {"port": "80,90", "to_port": "81,91"}), ("port", {"port": "80,90", "to_port": "80"}), ("port", {"port": "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16"}), ("port", {"port": "10-20", "to_port": "30-35"}), ("ip", {"to": "abc"}),
                         ("net", {"to": "198.51.100.9"}), ("net", {"to": "192.0.2.127"}), ("source", {"source": "2001:db8::1"}), ("source", {"source": "0.0.0.0/0"}), ("proto", {"proto": "icmp"}),
                         ("name", {"name": ""}), ("minutes", {"minutes": -1}), ("minutes", {"minutes": 10 ** 9}), ("minutes", {"minutes": "x"}), ("wan", {"wan": "lan"})):
            with self.subTest(d):
                self.no(motif, "port.open", **OPEN | d)
        self.no("taken", "port.open", **OPEN | {"proto": "tcp_udp", "port": "400-500"})

    def test_plusieurs_ports_dans_une_seule_ouverture(self):
        e = self.do("port.open", word="8080,8443", **OPEN | {"proto": "tcp", "port": "8080, 8443"})
        self.assertEqual(e["state"], "ok")
        self.assertEqual(self.rule("8080,8443")["fwd_port"], "8080,8443")
        self.no("taken", "port.open", **OPEN | {"proto": "tcp", "port": "8443"})
        self.assertEqual(self.act.plan("port.open", OPEN | {"proto": "tcp", "port": "9000,22"}, "")["warn"][0][0], "admin")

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

    def test_les_deux_formats_d_identifiant_sont_reconnus(self):
        """Les passerelles récentes numérotent leurs ouvertures avec un UUID, les anciennes avec 24 caractères."""
        for i in ("0a1b2c3d-1111-4222-8333-0123456789ab", "0a1b2c3d4e5f60718293a4b5"):
            with self.subTest(id=i):
                self.rule("443")["_id"] = i
                self.assertEqual(self.do("port.pause", id=i)["state"], "ok")
                self.assertFalse(self.rule("443")["enabled"])
                self.assertEqual(self.do("port.resume", id=i)["state"], "ok")
                e = self.do("port.close", id=i)
                self.assertIsNone(self.rule("443"))
                self.act.do(self.act.undo(e["id"], "")["token"], "", "")
                self.assertTrue(self.rule("443")["enabled"])

    def test_un_identifiant_inattendu_est_refuse_meme_s_il_existe(self):
        for bad in ("../user/1", "0a1b2c3d-1111-4222-8333-0123456789ab/x", "0a1b2c3d11114222-8333-0123456789ab", "", 7, None):
            self.rule("443")["_id"] = bad
            self.no("unknown", "port.pause", id=bad)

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

    def clash(self):
        return dhcp_view(self.gw.rest["networkconf"], self.gw.rest["user"], self.stas, self.devs)["conflicts"]

    def test_deux_reservations_pour_la_meme_adresse(self):
        self.gw.rest["user"].append({"mac": C, "use_fixedip": True, "fixed_ip": "192.0.2.77", "network_id": "n1"})
        self.gw.rest["user"][0] |= {"use_fixedip": True, "fixed_ip": "192.0.2.77", "network_id": "n1"}
        self.assertEqual([(c["ip"], c["why"]) for c in self.clash()], [("192.0.2.77", "both")])

    def test_reservee_a_l_un_et_utilisee_par_l_autre(self):
        self.stas[1]["ip"] = "192.0.2.30"
        self.stas.append({"mac": C, "ip": "192.0.2.20"})
        self.assertEqual([(c["ip"], c["why"]) for c in self.clash()], [("192.0.2.20", "reserved")])

    def test_adresse_d_un_equipement_ou_de_la_passerelle(self):
        self.stas += [{"mac": C, "ip": "192.0.2.5"}, {"mac": "02:00:00:00:00:77", "ip": "192.0.2.1"}, {"mac": AP, "ip": "192.0.2.6"}]
        self.assertEqual([(c["ip"], c["why"], c["macs"]) for c in self.clash()], [("192.0.2.1", "gateway", ["02:00:00:00:00:77"]), ("192.0.2.5", "gear", sorted([C, SW]))])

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

    def test_une_ouverture_limitee_n_est_jamais_dite_ouverte_a_tous(self):
        g = [{"_id": "g1", "name": "Amis", "group_members": ["203.0.113.7", "203.0.113.8"]}, {"_id": "g2", "name": "Liste", "group_members": [f"203.0.113.{i}" for i in range(9)]}]
        see = lambda **k: ports_view([{**RULE, "_id": "a", **k}], [], [], g)[0]["source"]
        self.assertEqual(see(), "")
        self.assertEqual(see(src="203.0.113.7", src_limiting_enabled=False), "")
        self.assertEqual(ports_view([{**RULE, "src": "203.0.113.7", "src_limiting_enabled": False}], [], [])[0]["idle"], "203.0.113.7")
        self.assertEqual(see(src="203.0.113.7"), "203.0.113.7")
        self.assertEqual(see(src="203.0.113.7", src_limiting_enabled=True, src_limiting_type="ip", src_firewall_group_id="g1"), "203.0.113.7")
        for key in ("src_firewall_group_id", "src_firewallgroup_id"):
            self.assertEqual(see(src_limiting_enabled=True, src_limiting_type="firewall_group", **{key: "g1"}), "Amis (203.0.113.7, 203.0.113.8)")
        self.assertEqual(see(src_limiting_enabled=True, src_limiting_type="firewall_group", src_firewall_group_id="g2"), "Liste (9)")
        self.assertEqual(see(src_limiting_enabled=True, src_limiting_type="firewall_group", src_firewall_group_id="inconnu"), "?")
        self.assertEqual(see(src_limiting_enabled=True), "?")

    def test_ports_vus_avant_redirection(self):
        """La passerelle note la connexion avant redirection : destination publique et port extérieur."""
        rules = [{"_id": "a", "name": "Bureau", "enabled": True, "log": True, "proto": "tcp", "dst_port": "16375", "fwd": "192.0.2.20", "fwd_port": "22"}, {"_id": "b", "name": "Jeu", "enabled": True, "proto": "udp", "dst_port": "27015", "fwd": "192.0.2.20", "fwd_port": "27015"}]
        x = {"src": "198.51.100.1", "cc": "FR", "p": 16375, "pr": "TCP", "dst": "203.0.113.9", "b": 0, "redir": 1, "n": 5, "t": 9}
        after = {**x, "p": 22, "dst": "192.0.2.20", "redir": 0}
        a, b = ports_view(rules, [x, after, {**x, "p": 22, "n": 40}], [])
        self.assertEqual((a["hits"], a["ips"], a["last"], a["logged"]), (5, 1, 9, True))
        self.assertEqual((b["hits"], b["logged"]), (0, False))


class Regles(Pass):
    """Bloquer ou autoriser depuis un tableau : une règle de pare-feu, placée en premier, reprise si elle n'est pas conforme."""
    def add(self, who="192.0.2.99", word="", **a):
        return self.do("rule.add", who, word, **{"action": "block", "way": "out", "device": "192.0.2.10", "what": "ip", "value": "203.0.113.7", **a})

    def refuse(self, motif, **a):
        self.no(motif, "rule.add", **{"action": "block", "way": "out", "device": "192.0.2.10", "what": "ip", "value": "203.0.113.7", **a})

    def test_ancienne_passerelle(self):
        self.gw.zone_key = "firewallZoneId"; e = self.add(); self.assertEqual(e["state"], "ok"); self.refuse("same"); self.assertEqual(len(self.gw.policies), 1)

    def test_regle_retenue_avant_le_changement_de_nom(self):
        """Une annulation ou une échéance enregistrée par une version précédente porte l'ancien nom du champ."""
        old = lambda b: {k: {"firewallZoneId" if i == "zoneId" else i: w for i, w in v.items()} if k in ("source", "destination") else v for k, v in b.items()}
        self.add(minutes=60); x = self.act.d["expires"][0]; x["rule"]["body"] = old(x["rule"]["body"])
        self.assertEqual(self.act._rule_end(self.act.gate(), x)[1], "")
        raw = {k: v for k, v in self.gw.policies[0].items() if k not in ("id", "index", "metadata")}; self.gw.policies.clear(); self.gw.order.clear()
        p = self.act._rule_restore(self.act.gate(), {"raw": old(raw), "until": 0, "show": x["rule"]["show"], "about": x["rule"]["about"]}, "x", "rule.restore"); p["send"]()
        self.assertEqual((self.gw.policies[0]["source"]["zoneId"], p["bad"](p["check"]())), ("z-in", ""))

    def test_bloquer_une_adresse_pour_un_appareil(self):
        self.gw.order["z-in", "z-out"] = ["ancienne"]
        e = self.add()
        p = self.gw.policies[0]
        self.assertEqual((e["state"], p["action"], p["source"]["zoneId"], p["destination"]["zoneId"]), ("ok", {"type": "BLOCK"}, "z-in", "z-out"))
        self.assertEqual(p["source"]["trafficFilter"], {"type": "MAC_ADDRESS", "macAddressFilter": {"macAddresses": [A]}})
        self.assertEqual(p["destination"]["trafficFilter"]["ipAddressFilter"]["items"], [{"type": "IP_ADDRESS", "value": "203.0.113.7"}])
        self.assertEqual(p["ipProtocolScope"], {"ipVersion": "IPV4"})
        self.assertEqual(self.gw.order["z-in", "z-out"], [p["id"], "ancienne"])

    def test_pays_domaine_application_et_port(self):
        self.add(what="country", value="de", port="443", proto="tcp")
        self.add(what="domain", value="Pub.Example.com")
        self.add(what="app", value="netflix")
        self.add(what="port", value="25", device="", word="25")
        a, b, c, d = self.gw.policies
        f = a["destination"]["trafficFilter"]
        self.assertEqual((f["type"], f["regionFilter"], f["portFilter"]["items"]), ("REGION", {"regions": ["DE"]}, [{"type": "PORT_NUMBER", "value": 443}]))
        self.assertEqual(a["ipProtocolScope"]["protocolFilter"], {"type": "NAMED_PROTOCOL", "protocol": {"name": "TCP"}, "matchOpposite": False})
        self.assertEqual(b["destination"]["trafficFilter"]["domainFilter"], {"type": "DOMAINS", "domains": ["pub.example.com"]})
        self.assertEqual(c["destination"]["trafficFilter"]["applicationFilter"], {"applicationIds": [2]})
        self.assertEqual((d["destination"]["trafficFilter"]["type"], d["ipProtocolScope"]["protocolFilter"]["type"], "trafficFilter" in d["source"]), ("PORT", "PRESET", False))

    def test_en_entree_les_reponses_attendues_passent_encore(self):
        self.add(way="in", what="country", value="CN", device="")
        p = self.gw.policies[0]
        self.assertEqual((p["source"]["zoneId"], p["source"]["trafficFilter"]["type"], p["destination"], p["connectionStateFilter"]),
                         ("z-out", "REGION", {"zoneId": "z-in"}, ["NEW", "INVALID"]))

    def test_autoriser_la_ou_le_retour_passe_deja(self):
        self.gw.replies = {("z-in", "z-out")}
        self.gw.system.append({**self.gw.system[0], "id": "retour", "source": {"zoneId": "z-out"}, "destination": {"zoneId": "z-in"}, "connectionStateFilter": ["ESTABLISHED", "RELATED"]})
        e = self.add(action="allow", minutes=60); self.assertEqual(e["state"], "ok", e)
        self.assertEqual(self.gw.policies[0]["action"], {"type": "ALLOW", "allowReturnTraffic": False})
        self.assertIs(self.act.d["expires"][0]["rule"]["body"]["action"]["allowReturnTraffic"], False)        # l'échéance reconnaît la règle telle qu'elle a été créée

    def test_autoriser_en_entree_reste_en_ipv4_et_se_confirme(self):
        a = {"action": "allow", "way": "in", "what": "country", "value": "DE", "device": "192.0.2.20"}
        self.refuse("device", **{**a, "device": ""})
        with self.assertRaises(Refus) as x:
            self.add(**a)
        self.assertEqual(x.exception.motif, "word")
        self.assertEqual(self.add(word="192.0.2.20", **a)["state"], "ok")
        p = self.gw.policies[0]
        self.assertEqual((p["action"], p["ipProtocolScope"]["ipVersion"]), ({"type": "ALLOW", "allowReturnTraffic": True}, "IPV4"))

    def test_entre_deux_reseaux(self):
        self.assertEqual(self.add(value="192.0.2.140")["state"], "ok")
        self.assertEqual(self.gw.policies[0]["destination"]["zoneId"], "z-iot")
        self.refuse("samenet", value="192.0.2.20")

    def test_refus(self):
        self.refuse("ip", value="x")
        self.refuse("country", what="country", value="Allemagne")
        self.refuse("domain", what="domain", value="a b")
        self.refuse("noapp", what="app", value="Inconnue")
        self.refuse("way", way="in", what="domain", value="example.com")
        self.refuse("port", what="port", value="0")
        self.refuse("net", device="198.51.100.4")
        self.refuse("gateway", device="192.0.2.1")
        self.refuse("kind", what="tout")
        self.refuse("minutes", minutes=-1)
        self.gw.zones = []
        self.refuse("nozones")
        self.gw.official = False
        self.refuse("nozones")

    def test_deja_faite(self):
        self.add()
        self.refuse("same")

    def test_appareil_important_ou_soi_meme(self):
        for who, dev in (("192.0.2.10", "192.0.2.10"), ("192.0.2.99", "192.0.2.20")):
            with self.assertRaises(Refus) as x:
                self.add(who=who, device=dev)
            self.assertEqual(x.exception.motif, "word")

    def test_pays_deja_filtre_par_la_passerelle(self):
        warn = lambda **a: [w[0] for w in self.act.plan("rule.add", {"action": "allow", "way": "out", "device": "192.0.2.10", "what": "country", "value": "DE", **a}, "x")["warn"]]
        self.assertIn("country-unknown", warn())
        self.gw.settings.append({"_id": "u", "key": "usg", "geo_ip_filtering_enabled": True, "geo_ip_filtering_block": "allow", "geo_ip_filtering_countries": "FR,BE", "geo_ip_filtering_traffic_direction": "both"})
        self.assertIn("country-blocked", warn())
        self.assertFalse([w for w in warn(value="FR") if w.startswith("country")])
        self.act.geo = lambda ip: "DE"
        self.assertIn("country-blocked", warn(what="ip", value="203.0.113.7"))
        self.gw.settings[-1]["geo_ip_filtering_traffic_direction"] = "ingress"
        self.assertNotIn("country-blocked", warn())

    def test_restriction_par_pays_lisible_sans_les_actions(self):
        self.gw.settings.append({"_id": "u", "key": "usg", "geo_ip_filtering_enabled": True, "geo_ip_filtering_block": "allow", "geo_ip_filtering_countries": "FR,BE", "geo_ip_filtering_traffic_direction": "inbound"})
        self.on = False
        self.assertEqual(self.act.region(), {"on": True, "allow": True, "in": True, "out": False, "countries": ["BE", "FR"]})

    def test_restriction_par_pays_dans_son_propre_reglage(self):
        self.gw.settings += [{"_id": "u", "key": "usg", "geo_ip_filtering_enabled": False}, {"_id": "g", "key": "usg_geo", "ip_filtering": {"enabled": True, "action": "allow", "countries": "fr, BE", "traffic_direction": "ingress"}}]
        want = {"on": True, "allow": True, "in": True, "out": False, "countries": ["BE", "FR"]}
        self.assertEqual(self.act.region(), want)          # le réglage récent l'emporte sur l'ancien
        f = self.gw.settings[-1]["ip_filtering"]
        f["countries"] = ["FR", "BE"]; self.assertEqual(self.act.region(), want)
        f.update(traffic_direction="outbound", action="block"); self.assertEqual(self.act.region(), {**want, "allow": False, "in": False, "out": True})
        self.gw.settings[-1].update(enabled=False, ip_filtering=None); self.assertFalse(self.act.region()["on"])

    def test_restriction_par_pays_introuvable(self):
        with self.assertRaises(Refus) as x:
            self.act.region()
        self.assertEqual(x.exception.motif, "nogeo")

    def test_mal_placee_elle_est_reprise(self):
        self.gw.order["z-in", "z-out"] = ["ancienne"]
        self.gw.ignore = ("order",)
        e = self.add(minutes=60)
        self.assertEqual((e["state"], e["why"], self.gw.policies, self.act.pending()), ("failed", "order", [], 0))

    def test_sans_son_filtre_elle_est_reprise(self):
        """Une règle dont la passerelle oublie la destination bloquerait tout."""
        self.gw.ignore = ("destination",)
        e = self.add()
        self.assertEqual((e["state"], e["why"], self.gw.policies), ("failed", "altered", []))

    def test_annuler_puis_remettre(self):
        e = self.add(minutes=60)
        r = self.act.do(self.act.undo(e["id"], "x")["token"], "", "x")
        self.assertEqual((r["state"], self.gw.policies, self.act.pending()), ("ok", [], 0))
        r = self.act.do(self.act.undo(r["id"], "x")["token"], "", "x")
        self.assertEqual((r["state"], len(self.gw.policies), self.act.pending()), ("ok", 1, 1))
        self.assertEqual(self.gw.order["z-in", "z-out"], [self.gw.policies[0]["id"]])

    def test_une_suppression_ne_se_demande_pas_directement(self):
        self.add()
        self.no("kind", "rule.close", id=self.gw.policies[0]["id"])

    def test_echeance(self):
        self.add(minutes=60)
        self.act.tick()
        self.assertEqual(len(self.gw.policies), 1)
        self.t += 3600
        self.act.tick()
        l = self.act.log()[0]
        self.assertEqual((self.gw.policies, self.act.pending(), l["kind"], l["state"], l["auto"]), ([], 0, "rule.close", "ok", True))

    def test_echeance_d_une_regle_modifiee_ailleurs(self):
        self.add(minutes=60)
        self.gw.policies[0]["action"] = {"type": "ALLOW"}
        self.t += 3600
        self.act.tick()
        self.assertEqual((len(self.gw.policies), self.act.pending(), self.act.log()[0]["kind"], self.act.log()[0]["why"]), (1, 0, "rule.close", "changed"))

    def test_beaucoup_de_regles(self):
        """Les listes de la passerelle arrivent par pages."""
        self.gw.apps = [{"id": i, "name": f"App {i}"} for i in range(450)]
        self.add(what="app", value="app 449")
        self.assertEqual(self.gw.policies[0]["destination"]["trafficFilter"]["applicationFilter"], {"applicationIds": [449]})


class Vpn(Pass):
    def setUp(self):
        super().setUp()
        self.gw.rest["networkconf"].append({"_id": "v1", "name": "Tunnel", "purpose": "vpn-client", "x_wireguard_private_key": "ne-doit-jamais-sortir"})

    def test_envoyer_un_appareil_puis_le_ramener(self):
        e = self.do("vpn", mac=A, vpn="v1", strict=True)
        r = self.gw.routes[0]
        self.assertEqual((e["state"], r["network_id"], r["enabled"], r["kill_switch_enabled"], r["target_devices"]), ("ok", "v1", True, True, [{"client_mac": A, "type": "CLIENT"}]))
        v = self.act.vpn()
        self.assertEqual(v, {"list": [{"id": "v1", "name": "Tunnel"}], "on": {A: {"id": "v1", "strict": True}}})
        self.assertNotIn("ne-doit-jamais-sortir", json.dumps(v))
        self.assertEqual(self.do("vpn", mac=A, vpn="")["state"], "ok")
        self.assertEqual((self.act.vpn()["on"], len(self.gw.routes)), ({}, 1))

    def test_annuler(self):
        e = self.do("vpn", mac=A, vpn="v1")
        self.act.do(self.act.undo(e["id"], "x")["token"], "", "x")
        self.assertFalse(self.gw.routes[0]["enabled"])

    def test_refus(self):
        self.no("vpn", "vpn", mac=A, vpn="autre")
        self.no("same", "vpn", mac=A, vpn="")
        self.no("gateway", "vpn", mac=SW, vpn="v1")
        self.gw.routes = None
        self.no("novpn", "vpn", mac=A, vpn="v1")
        self.assertEqual(self.act.vpn(), {"list": [], "on": {}})

    def test_une_autre_route_est_signalee_et_laissee(self):
        autre = {"_id": "z", "description": "Perso", "enabled": True, "network_id": "v1", "target_devices": [{"client_mac": A, "type": "CLIENT"}]}
        self.gw.routes.append(dict(autre))
        self.assertIn("otherroute", [w[0] for w in self.act.plan("vpn", {"mac": A, "vpn": "v1"}, "x")["warn"]])
        self.do("vpn", mac=A, vpn="v1")
        self.assertEqual(self.gw.routes[0], autre)


class Journaux(Pass):
    """Vérifier que tout est journalisé, compléter ce qui manque sans changer ce qui passe ou non, puis revenir en arrière."""
    TO = {"ip": "192.0.2.61", "port": 5514}
    BODY = {"enabled": True, "loggingEnabled": False, "action": {"type": "BLOCK"}, "source": {"zoneId": "z-in"}, "destination": {"zoneId": "z-out"}, "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}}

    @property
    def sys(self): return next(r for r in self.gw.settings if r["key"] == "rsyslogd")

    def rule(self, name, **k):
        p = {**self.BODY, "id": "p-" + name, "name": name, "metadata": {"origin": "USER_DEFINED"}, **k}
        self.gw.policies.append(p)
        self.gw.order.setdefault((p["source"]["zoneId"], p["destination"]["zoneId"]), []).append(p["id"])
        return p

    def seen(self): return {(x["k"], x["name"]): x["state"] for x in self.act.logs()["list"]}
    def made(self): return [p for p in self.gw.policies if p["name"].startswith("NetStat Journal")]

    def refuse(self):
        """La passerelle a déjà refusé de journaliser ses règles intégrées : il reste à créer des règles."""
        self.act.locked = {p["id"] for p in self.gw.system}

    def ticked(self): return {(p["source"]["zoneId"], p["destination"]["zoneId"]) for p in self.gw.system if p["loggingEnabled"]}

    def test_coche_les_regles_integrees_sans_rien_creer(self):
        was = copy.deepcopy(self.gw.system); e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], self.act.logs()["n"], self.made()), ("ok", 0, []))
        self.assertEqual(self.gw.system, [{**p, "loggingEnabled": True} for p in was])
        self.assertEqual({tuple(b) for m, u, b in self.gw.writes if m == "PATCH"}, {("loggingEnabled",)}); self.assertNotIn("POST", {m for m, u, b in self.gw.writes})
        p = self.act.undo(e["id"], "x"); self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok"); self.assertEqual(self.gw.system, was)

    def test_rien_n_autorise_annonce_quand_rien_n_est_cree(self):
        p = self.act.plan("logs.set", dict(self.TO), "x"); self.assertNotIn(["logs-allow", ""], p["warn"])

    def test_passerelle_les_blocages_seulement(self):
        """Ce que la passerelle envoie, dont le journal lui-même, ne doit jamais être journalisé : chaque ligne en ferait naître une autre."""
        self.gw.zones.append({"id": "z-gw", "name": "Gateway", "networkIds": []}); base = self.gw.system[0]
        for a, b, act in (("z-gw", "z-in", "ALLOW"), ("z-gw", "z-out", "ALLOW"), ("z-in", "z-gw", "ALLOW"), ("z-out", "z-gw", "BLOCK")):
            self.gw.system.append({**base, "id": f"sys-{a}-{b}", "action": {"type": act}, "source": {"zoneId": a}, "destination": {"zoneId": b}})
        self.assertEqual(self.do("logs.set", **self.TO)["state"], "ok"); self.assertEqual({p for p in self.ticked() if "z-gw" in p}, {("z-out", "z-gw")})

    def narrow(self, id, a, b, act, **k):
        """Règle intégrée qui ne vise qu'une partie du trafic d'une paire de zones."""
        p = {**self.BODY, "id": id, "name": id, "action": {"type": act}, "source": {"zoneId": a}, "destination": {"zoneId": b, "trafficFilter": {"type": "PORT"}},
             "connectionStateFilter": [], "loggingEnabled": False, "metadata": {"origin": "SYSTEM_DEFINED"}, **k}
        self.gw.system.insert(0, p); return p

    def test_coche_les_regles_integrees_ciblees(self):
        """« Allow Port Forward » et « Isolated Networks » : sans elles, on ne sait ni qui est entré ni ce qui est isolé."""
        self.gw.zones.append({"id": "z-gw", "name": "Gateway", "networkIds": []})
        self.narrow("Allow Port Forward NPM", "z-out", "z-in", "ALLOW"); self.narrow("Isolated Networks", "z-in", "z-iot", "BLOCK", metadata={"origin": "DERIVED"})
        no = [self.narrow("Block Invalid Traffic", "z-out", "z-in", "BLOCK", connectionStateFilter=["INVALID"]), self.narrow("Allow mDNS", "z-in", "z-gw", "ALLOW"),
              self.narrow("Allow DHCPv6", "z-out", "z-gw", "ALLOW"), self.narrow("Coupée", "z-out", "z-in", "ALLOW", enabled=False), self.narrow("Interne", "z-in", "z-iot", "ALLOW")]
        s = self.seen(); self.assertEqual((s["rule", "Allow Port Forward NPM"], s["rule", "Isolated Networks"]), ("off", "off")); self.assertFalse({("rule", p["name"]) for p in no} & set(s))
        was = copy.deepcopy(self.gw.system); e = self.do("logs.set", **self.TO); s = self.seen()
        self.assertEqual((e["state"], s["rule", "Allow Port Forward NPM"], s["rule", "Isolated Networks"], self.act.logs()["n"], self.made()), ("ok", "ok", "ok", 0, []))
        self.assertFalse(any(p["loggingEnabled"] for p in self.gw.system if p["id"] in {x["id"] for x in no}))
        p = self.act.undo(e["id"], "x"); self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok"); self.assertEqual(self.gw.system, was)

    def test_regle_integree_ciblee_refusee_reste_a_cocher_a_la_main(self):
        self.narrow("Allow Port Forward NPM", "z-out", "z-in", "ALLOW"); self.gw.fixed = True; self.do("logs.set", **self.TO)
        x = next(x for x in self.act.logs()["list"] if x["name"] == "Allow Port Forward NPM"); self.assertEqual((x["state"], x["why"]), ("manual", "locked"))
        self.gw.fixed = False; self.gw.system[0]["loggingEnabled"] = True; self.assertEqual(self.seen()["rule", "Allow Port Forward NPM"], "ok")

    def test_ne_coche_pas_les_retours_ni_en_double(self):
        self.back(); self.rule("LOG - Sortie LAN", action={"type": "ALLOW"}, loggingEnabled=True)
        for p in self.gw.system: p.setdefault("loggingEnabled", False)
        self.do("logs.set", **self.TO); self.assertFalse(any(p["loggingEnabled"] for p in self.gw.system if p["id"].startswith("retour-"))); self.assertNotIn(("z-in", "z-out"), self.ticked())

    def test_regles_integrees_refusees_puis_regles_creees(self):
        self.gw.fixed = True; e = self.do("logs.set", **self.TO)
        self.assertEqual((e["state"], e["why"], self.made()), ("failed", "partial", [])); self.assertEqual(self.act.logs()["last"], "System defined policy can't be updated")
        s = self.seen(); self.assertEqual((s["pair", "Internal → External"], s["pair", "External → Internal"]), ("missing", "manual"))
        self.assertIn(["logs-allow", ""], self.act.plan("logs.set", {}, "x")["warn"])
        self.assertEqual(self.do("logs.set")["state"], "ok"); self.assertEqual(len(self.made()), 3); self.assertEqual(self.act.logs()["n"], 0)

    def test_un_acces_refuse_ou_une_panne_ne_fait_rien_creer(self):
        real = self.gw.handle
        for code in (403, 429, 500):
            with self.subTest(code):
                self.gw.handle = lambda m, p, b=None: (code, {}) if m == "PATCH" else real(m, p, b)
                p = self.act.plan("logs.set", dict(self.TO), "x")
                try: self.act.do(p["token"], "", "x")
                except HttpError: pass
                self.assertEqual(self.seen()["pair", "Internal → External"], "off")

    def test_dit_ce_qui_manque_sans_rien_ecrire(self):
        self.rule("Caméras", source={"zoneId": "z-in", "trafficFilter": {"type": "MAC_ADDRESS"}}); self.rule("Muette", enabled=False)
        self.assertEqual(self.seen(), {("syslog", ""): "off", ("default", ""): "off", ("forward", "Site"): "off", ("rule", "Caméras"): "off",
                                       **{("pair", f"{a} → {b}"): "off" for a in ("Internal", "External", "Objets") for b in ("Internal", "External", "Objets") if a != b}})
        d = self.act.logs(); self.assertEqual((d["n"], d["server"]), (10, "")); self.assertEqual(self.gw.writes, [])

    def test_ancienne_passerelle(self):
        self.refuse(); self.gw.zone_key = "firewallZoneId"; e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], self.act.logs()["n"]), ("ok", 0)); self.assertEqual(len(self.made()), 3)

    def test_dit_pourquoi_la_passerelle_a_refuse(self):
        self.refuse()
        real = self.gw.handle
        self.gw.handle = lambda m, p, b=None: (400, {"statusCode": 400, "message": "zone inconnue"}) if m == "POST" and "firewall/policies" in p else real(m, p, b)
        e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], e["why"]), ("failed", "partial")); self.assertEqual(self.act.logs()["last"], "zone inconnue")
        self.gw.handle = real; self.do("logs.set", **self.TO); self.assertEqual(self.act.logs()["last"], "")

    def deny(self, *paths, status=403):
        real = self.gw.handle
        self.gw.handle = lambda m, p, b=None: (status, {}) if any(x in p for x in paths) else real(m, p, b)

    def test_une_lecture_refusee_n_efface_pas_les_autres(self):
        self.deny("get/setting"); d = self.act.logs(); s = self.seen()
        self.assertEqual((s["syslog", ""], s["default", ""], s["forward", "Site"], s["pair", "Internal → External"]), ("denied", "denied", "off", "off"))
        self.assertEqual((d["denied"], d["server"]), ("part", "")); self.assertEqual(self.gw.writes, [])
        with self.assertRaises(HttpError):              # compléter demande de tout lire : rien n'est fait à moitié
            self.act.plan("logs.set", dict(self.TO), "x")
        self.assertEqual(self.gw.writes, [])

    def test_pare_feu_ou_ouvertures_refuses(self):
        self.deny("rest/portforward", "integration/v1"); s = self.seen()
        self.assertEqual((s["syslog", ""], s["forward", ""], s["zones", ""]), ("off", "denied", "denied"))

    def test_dit_si_le_compte_est_en_lecture_seule(self):
        self.deny("get/setting"); self.gw.me = {"role": "readonly"}; self.assertEqual(self.act.logs()["denied"], "readonly")
        self.gw.me = None; self.assertEqual(self.act.logs()["denied"], "part")

    def test_tout_refuse_reste_une_erreur(self):
        self.deny("/", status=401)
        with self.assertRaises(HttpError):
            self.act.logs()

    def test_une_autre_panne_n_est_pas_un_refus(self):
        self.deny("get/setting", status=500)
        with self.assertRaises(HttpError):
            self.act.logs()

    def test_complete_tout_puis_revient_en_arriere(self):
        cam, was = self.rule("Caméras", source={"zoneId": "z-in", "trafficFilter": {"type": "MAC_ADDRESS"}}), dict(self.sys)
        e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], e["why"]), ("ok", ""), e)
        self.assertEqual(set(self.seen().values()), {"ok"}); self.assertEqual(self.act.logs()["n"], 0)
        self.assertTrue(cam["loggingEnabled"]); self.assertEqual(cam["action"], {"type": "BLOCK"}); self.assertTrue(self.gw.rest["portforward"][0]["log"]); self.assertEqual(self.gw.rest["portforward"][0]["champ_inconnu"], "gardé")
        self.assertIn("firewall_default_policy", self.sys["contents"]); self.assertEqual(self.sys["ip"], "192.0.2.61")
        self.no("same", "logs.set", **self.TO)
        p = self.act.undo(e["id"], "x"); self.assertIn(["syslog-stop", ""], p["warn"])
        self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok")
        self.assertEqual(self.gw.policies, [cam]); self.assertFalse(cam["loggingEnabled"]); self.assertFalse(self.gw.rest["portforward"][0]["log"]); self.assertEqual(self.sys, was)

    def test_retire_aussi_les_regles_creees(self):
        self.refuse(); e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], len(self.made())), ("ok", 3))
        p = self.act.undo(e["id"], "x"); self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok"); self.assertEqual(self.gw.policies, [])

    def test_la_regle_creee_passe_apres_les_blocages(self):
        self.refuse()
        self.rule("Caméras"  , source={"zoneId": "z-in", "trafficFilter": {"type": "MAC_ADDRESS"}})
        self.do("logs.set", **self.TO)
        p = next(p for p in self.made() if p["destination"]["zoneId"] == "z-out" and p["source"]["zoneId"] == "z-in")
        self.assertEqual(self.gw.order["z-in", "z-out"], ["p-Caméras", p["id"]])
        self.assertEqual((p["enabled"], p["loggingEnabled"], p["action"]["type"], p["connectionStateFilter"]), (True, True, "ALLOW", ["NEW"]))
        posts = [b for m, u, b in self.gw.writes if m == "POST"]; self.assertTrue(posts and not any(b["enabled"] for b in posts))       # active seulement une fois rangée

    def test_n_autorise_jamais_ce_que_la_passerelle_bloque(self):
        self.refuse()
        self.do("logs.set", **self.TO)
        self.assertEqual({(p["source"]["zoneId"], p["destination"]["zoneId"]) for p in self.made()}, {("z-in", "z-out"), ("z-in", "z-iot"), ("z-iot", "z-out")})

    def test_un_blocage_qui_passerait_apres_empeche_la_creation(self):
        self.refuse()
        self.gw.system.insert(0, {**self.BODY, "id": "tri", "name": "Applications bloquées", "metadata": {"origin": "ORCHESTRATED"}})
        self.assertEqual(self.seen()["pair", "Internal → External"], "manual")
        self.do("logs.set", **self.TO); self.assertNotIn(("z-in", "z-out"), {(p["source"]["zoneId"], p["destination"]["zoneId"]) for p in self.made()})

    def test_reconnait_la_regle_de_l_utilisateur(self):
        self.refuse()
        self.rule("LOG - Sortie LAN", action={"type": "ALLOW"}, loggingEnabled=True, connectionStateFilter=["NEW"])
        self.assertEqual(self.seen()["pair", "Internal → External"], "ok")
        self.gw.policies[0]["ipProtocolScope"] = {"ipVersion": "IPV4"}; self.assertEqual(self.seen()["pair", "Internal → External"], "missing")

    def back(self, **k):
        """La passerelle refuse « autoriser le retour » vers Internet : ses réponses y passent déjà."""
        self.gw.replies = {("z-in", "z-out"), ("z-iot", "z-out")}
        for z in ("z-in", "z-iot"):
            self.gw.system.insert(0, {**self.BODY, "id": "retour-" + z, "name": "Allow Return Traffic", "action": {"type": "ALLOW", "allowReturnTraffic": False}, "source": {"zoneId": "z-out"}, "destination": {"zoneId": z},
                                      "connectionStateFilter": ["ESTABLISHED", "RELATED"], "schedule": {"mode": "ALWAYS"}, "metadata": {"origin": "SYSTEM_DEFINED"}, **k})

    def test_retour_deja_autorise_par_la_passerelle(self):
        self.refuse()
        self.back(); e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], e["why"], self.act.logs()["n"], self.act.last), ("ok", "", 0, ""))
        self.assertEqual({p["destination"]["zoneId"]: p["action"]["allowReturnTraffic"] for p in self.made()}, {"z-out": False, "z-iot": True})
        self.assertTrue(all(p["enabled"] for p in self.made()))

    def test_retour_refuse_sans_regle_qui_le_laisse_passer(self):
        self.refuse()
        for k in ({"enabled": False}, {"action": {"type": "BLOCK"}}, {"connectionStateFilter": ["NEW"]}, {"source": {"zoneId": "z-out", "trafficFilter": {"type": "PORT"}}}):
            with self.subTest(k):
                self.gw.system = [p for p in self.gw.system if not p["id"].startswith("retour-")]; self.gw.policies.clear(); self.back(**k)
                for p in self.gw.system:
                    if p["destination"]["zoneId"] == "z-out" and p["action"]["type"] == "ALLOW":
                        p["action"] = {"type": "ALLOW", "allowReturnTraffic": True}
                e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], self.act.last), ("failed", "Return traffic can't be allowed"))
                self.assertNotIn("z-out", {p["destination"]["zoneId"] for p in self.made()})

    def test_retour_comme_la_regle_qui_porte_deja_le_trafic(self):
        self.refuse()
        self.gw.replies = {("z-in", "z-out"), ("z-iot", "z-out")}
        for p in self.gw.system:
            p["action"] = {**p["action"], "allowReturnTraffic": False}
        self.assertEqual(self.do("logs.set", **self.TO)["state"], "ok")

    def test_regle_mal_rangee_est_retiree(self):
        self.refuse()
        class Tete(list): append = lambda s, x: s.insert(0, x)         # la passerelle la range en premier et n'en démord pas
        self.gw.ignore, self.gw.order["z-in", "z-out"] = ("order",), Tete(["ancienne"])
        e = self.do("logs.set", **self.TO)
        self.assertEqual((e["state"], e["why"]), ("failed", "partial")); self.assertNotIn("NetStat Journal Internal vers External", [p["name"] for p in self.gw.policies])

    def test_ce_qui_a_ete_fait_a_moitie_s_annule_aussi(self):
        cam = self.rule("Caméras", loggingEnabled=False); self.gw.ignore = ("patch",)
        e = self.do("logs.set", **self.TO); self.assertEqual((e["state"], e["why"]), ("failed", "partial"))
        self.assertEqual(self.seen()["rule", "Caméras"], "off"); self.assertTrue(next(x for x in self.act.log() if x["id"] == e["id"])["undo"])
        p = self.act.undo(e["id"], "x"); self.assertEqual(self.act.do(p["token"], "", "x")["state"], "ok"); self.assertEqual(self.gw.policies, [cam])

    def test_garde_le_serveur_deja_regle(self):
        self.sys.update(enabled=True, this_controller=False, ip="192.0.2.8", port=514)
        self.assertEqual(self.act.logs()["server"], "192.0.2.8:514")
        self.do("logs.set"); self.assertEqual((self.sys["ip"], self.sys["port"]), ("192.0.2.8", 514)); self.assertEqual(self.seen()["default", ""], "ok")

    def test_sans_adresse_ni_serveur(self):
        self.no("ip", "logs.set")

    def test_sans_pare_feu_par_zones(self):
        self.gw.zones = []
        self.assertEqual(self.seen(), {("syslog", ""): "off", ("default", ""): "off", ("forward", "Site"): "off", ("zones", ""): "manual"})
        self.assertEqual(self.do("logs.set", **self.TO)["state"], "ok")

    def test_une_ouverture_de_port_est_journalisee(self):
        self.do("port.open", **{"name": "Jeu", "port": "27015", "to": "192.0.2.10", "to_port": "27015", "proto": "udp"})
        self.assertTrue(next(r for r in self.gw.rest["portforward"] if r["name"] == "Jeu")["log"])


if __name__ == "__main__":
    unittest.main()
