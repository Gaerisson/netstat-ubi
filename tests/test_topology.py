import unittest
from app.topology import build

m = lambda n: f"02:00:00:00:00:{n:02x}"
GW, AP, SW = m(1), m(2), m(3)


def cl(n, port=None, via=GW, **x):
    return {"id": m(n), "ip": f"192.168.1.{n}", "name": f"pc{n}", "wired": True, "port": port, "via": via, "sw": "", "ap": "", "link": 1000, **x}


def net(clients=(), aps=(), switches=(), **x):
    return {"gateway": {"id": GW, "name": "Passerelle", "model": "UCG", "up": True, "ports": [{"i": 1, "speed": 2500, "poe": 4.2, "errors": 3, "down": 5.0, "upl": 1.0}]},
            "wans": [{"id": "WAN", "isp": "Fibre", "up": True, "active": True}, {"id": "WAN2", "isp": "", "up": False, "active": False}],
            "aps": list(aps), "switches": list(switches), "clients": list(clients), **x}


def ap(n=2, port=1, mac=GW, kind="wire"):
    return {"id": m(n), "name": "Borne", "model": "U7", "up": True, "uplink": {"type": kind, "name": "", "mac": mac, "port": port, "speed": 1000}, "down": 1.0, "upl": .5}


def snmp(ports=(), fdb=None, neigh=(), mac=SW, host="192.168.1.3", **x):
    return {"rack": {"name": "Baie", "host": host, "error": "", "net": {"name": "sw", "descr": "", "brand": "Netgear", "mac": mac, "ports": list(ports), "fdb": fdb or {}, "neigh": list(neigh)}, **x}}


def tree(*a, **k):
    return {n["id"]: n for n in build(*a, **k)["nodes"]}


class Auto(unittest.TestCase):
    def test_internet_isps_gateway(self):
        r = build(net()); n = {x["id"]: x for x in r["nodes"]}
        self.assertEqual([(x["id"], x["k"], x["p"]) for x in r["nodes"]], [("net", "net", ""), ("wan:WAN", "wan", "net"), ("wan:WAN2", "wan", "net"), (GW, "gw", "wan:WAN")])
        self.assertEqual([(l["a"], l["b"]) for l in r["links"]], [("wan:WAN2", GW)]); self.assertFalse(n["wan:WAN2"]["up"])

    def test_nothing_known_yet(self):
        self.assertEqual(build({}), {"nodes": [], "links": []})

    def test_single_wired_client_sits_on_its_port(self):
        n = tree(net([cl(10, 1)]))[m(10)]
        self.assertEqual((n["p"], n["port"], n["how"], n["sure"]), (GW, 1, "unifi", True))
        self.assertEqual({k: n["link"].get(k) for k in ("speed", "poe", "err")}, {"speed": 2500, "poe": 4.2, "err": 3})

    def test_wifi_client_under_its_access_point(self):
        n = tree(net([cl(10, via=AP, wired=False)], [ap()]))
        self.assertEqual((n[m(10)]["p"], n[m(10)]["link"]["wifi"], n[AP]["p"], n[AP]["port"]), (AP, True, GW, 1))

    def test_wifi_client_carries_its_band(self):
        n = tree(net([cl(10, via=AP, wired=False, band="5"), cl(11, 1)], [ap()]))
        self.assertEqual((n[m(10)]["link"]["band"], n[m(11)]["link"].get("band")), ("5", None))

    def test_link_carries_network_and_signal(self):
        far = {**ap(kind="wireless"), "uplink": {**ap(kind="wireless")["uplink"], "signal": -61}}
        n = tree(net([cl(10, 1, net="Objets", vlan=20), cl(11, via=AP, wired=False, sig=-52, net="Maison", vlan=None)], [far]))
        self.assertEqual([n[m(10)]["link"].get(k) for k in ("net", "vlan", "sig")], ["Objets", 20, None])
        self.assertEqual([n[m(11)]["link"].get(k) for k in ("net", "vlan", "sig")], ["Maison", None, -52])
        self.assertEqual(n[AP]["link"].get("sig"), -61)

    def test_unknown_attachment_goes_to_the_gateway_and_says_so(self):
        n = tree(net([cl(10, via="")]))[m(10)]
        self.assertEqual((n["p"], n["how"], n["sure"]), (GW, "none", False))

    def test_several_devices_on_one_port_reveal_a_hidden_box(self):
        n = tree(net([cl(10, 5), cl(11, 5), cl(12, 6)])); g = n[f"d:{GW}:5"]
        self.assertEqual((g["k"], g["p"], g["port"], g["sure"], g["name"]), ("guess", GW, 5, False, ""))
        self.assertEqual([n[m(i)]["p"] for i in (10, 11, 12)], [g["id"], g["id"], GW])

    def test_wifi_clients_do_not_reveal_a_box(self):
        self.assertNotIn(f"d:{GW}:1", tree(net([cl(10, via=AP, wired=False), cl(11, via=AP, wired=False)], [ap()])))

    def test_one_known_switch_on_the_port_takes_the_others(self):
        sw = {"id": SW, "name": "Switch", "up": True, "ports": [], "uplink": {"mac": GW, "port": 5}}
        n = tree(net([cl(10, 5)], switches=[sw]))
        self.assertEqual((n[m(10)]["p"], n[m(10)]["sure"], n[SW]["p"]), (SW, False, GW))

    def test_absent_devices_are_left_out(self):
        self.assertNotIn(m(10), tree(net([{"id": m(10), "name": "vieux", "on": False}])))

    def test_uplink_loop_between_devices_is_cut(self):
        a = {"id": SW, "name": "a", "up": True, "ports": [], "uplink": {"mac": AP, "port": 1}}
        n = tree(net(aps=[ap(mac=SW)], switches=[a]))
        self.assertIn(GW, (n[SW]["p"], n[AP]["p"]))


class Snmp(unittest.TestCase):
    PORTS = [{"i": i, "name": f"g{i}", "up": True, "speed": 10000, "poe": None, "down": 2.0, "upl": 1.0, "errors": 0} for i in range(1, 6)]

    def test_switch_replaces_the_client_it_was(self):
        n = tree(net([cl(3, 5)]), snmp(self.PORTS))
        self.assertEqual((n[SW]["k"], n[SW]["name"], n[SW]["p"], n[SW]["port"], len(n[SW]["ports"])), ("sw", "Baie", GW, 5, 5))

    def test_matched_by_address_when_the_bridge_mac_differs(self):
        self.assertEqual(tree(net([cl(3, 5)]), snmp(self.PORTS, mac=m(99)))[SW]["k"], "sw")

    def test_silent_switch_still_shown_down(self):
        s = snmp(); s["rack"].update(net={}, error="timeout")
        n = tree(net(), s)["s:rack"]
        self.assertEqual((n["up"], n["err"], n["p"], n["sure"]), (False, "timeout", GW, False))

    def test_address_table_places_devices_dotted(self):
        n = tree(net([cl(3, 5), cl(10, 5), cl(11, 5)]), snmp(self.PORTS, {GW: 1, m(10): 2, m(11): 3}))
        self.assertEqual([(n[m(i)]["p"], n[m(i)]["port"], n[m(i)]["how"], n[m(i)]["sure"]) for i in (10, 11)], [(SW, 2, "fdb", False), (SW, 3, "fdb", False)])
        self.assertEqual((n[SW]["p"], n[m(10)]["link"]["speed"]), (GW, 10000))

    def test_upstream_port_found_without_the_gateway_address(self):
        n = tree(net([cl(3, 5), cl(10, 5), cl(20, 6), cl(21, 7)]), snmp(self.PORTS, {m(20): 1, m(21): 1, m(10): 2}))
        self.assertEqual((n[m(20)]["p"], n[m(21)]["p"], n[m(10)]["p"]), (GW, GW, SW))

    def test_hidden_box_behind_a_switch_port(self):
        n = tree(net([cl(3, 5), cl(10, 5), cl(11, 5)]), snmp(self.PORTS, {GW: 1, m(10): 2, m(11): 2}))
        self.assertEqual((n[m(10)]["p"], n[f"d:{SW}:2"]["p"]), (f"d:{SW}:2", SW))

    def test_neighbour_is_certain(self):
        n = tree(net([cl(3, 5)], [ap(port=5)]), snmp(self.PORTS, {GW: 1, AP: 4}, [{"port": 4, "mac": AP, "name": "", "rport": "eth0"}]))
        self.assertEqual((n[AP]["p"], n[AP]["port"], n[AP]["how"], n[AP]["sure"]), (SW, 4, "lldp", True))

    def test_speed_read_from_the_switch_own_uplink(self):
        up = [{"i": 1, "speed": 10000, "poe": None, "errors": 0, "down": 3.0, "upl": 2.0}]
        n = next(x for x in tree(net(), snmp(up, {GW: 1})).values() if x["k"] == "sw")      # port côté passerelle inconnu
        self.assertEqual((n["p"], n["port"], n["link"].get("speed")), (GW, None, 10000))

    def test_unknown_neighbour_is_drawn(self):
        n = tree(net([cl(3, 5)]), snmp(self.PORTS, {GW: 1}, [{"port": 4, "mac": m(77), "name": "coeur", "rport": "1"}]))
        self.assertEqual((n[m(77)]["name"], n[m(77)]["p"], n[m(77)]["how"]), ("coeur", SW, "lldp"))

    def test_two_switches_in_a_row(self):
        s = {**snmp(self.PORTS, {GW: 1, m(4): 2, m(10): 2}), "bureau": {**snmp(self.PORTS, {GW: 5, SW: 5, m(10): 3}, mac=m(4), host="192.168.1.4")["rack"], "name": "Bureau"}}
        n = tree(net([cl(3, 5), cl(4, 5), cl(10, 5)]), s)
        self.assertEqual([(n[i]["p"], n[i]["port"]) for i in (SW, m(4), m(10))], [(GW, 5), (SW, 2), (m(4), 3)])

    def test_clients_of_a_unifi_switch_stay_on_it(self):
        u = {"id": m(5), "name": "Flex", "up": True, "ports": [], "uplink": {"mac": GW, "port": 5}}
        n = tree(net([cl(3, 5), cl(10, 7, via=m(5))], switches=[u]), snmp(self.PORTS, {GW: 1, m(5): 2, m(10): 2}))
        self.assertEqual((n[m(5)]["p"], n[m(10)]["p"], n[m(10)]["port"], n[m(10)]["sure"]), (SW, m(5), 7, True))

    def test_without_unifi_the_switch_shows_what_it_sees(self):
        n = tree({}, snmp(self.PORTS, {m(10): 2}))
        self.assertEqual((n["s:rack"]["p"], n[m(10)]["p"], n[m(10)]["name"]), ("net", "s:rack", m(10)))


class Manual(unittest.TestCase):
    def one(self, nodes, *a, links=None, **k):
        return build(net(*a, **k), {}, {"nodes": nodes, "links": links or {}})

    def test_correction_wins_over_detection(self):
        n = {x["id"]: x for x in self.one({m(10): {"parent": m(11), "port": 3, "name": "", "icon": "", "x": 5, "y": 6, "group": "TV", "hidden": True}}, [cl(10, 1), cl(11, 2)])["nodes"]}[m(10)]
        self.assertEqual([n[k] for k in ("p", "port", "how", "sure", "x", "y", "group", "hidden")], [m(11), 3, "manual", True, 5, 6, "TV", True])

    def test_added_switch_takes_the_place_of_the_hidden_box(self):
        n = {x["id"]: x for x in self.one({"m:1": {"added": "sw", "name": "Baie", "parent": GW, "port": 5}}, [cl(10, 5), cl(11, 5)])["nodes"]}
        self.assertEqual((n["m:1"]["k"], n["m:1"]["name"], n["m:1"]["man"], n[m(10)]["p"], n[m(10)]["sure"]), ("sw", "Baie", True, "m:1", False)); self.assertNotIn(f"d:{GW}:5", n)

    def test_loop_or_vanished_parent_falls_back(self):
        n = {x["id"]: x for x in self.one({m(10): {"parent": m(11)}, m(11): {"parent": m(10)}, m(12): {"parent": m(99)}, GW: {"parent": m(12)}}, [cl(i, i) for i in (10, 11, 12)])["nodes"]}
        self.assertEqual((n[m(12)]["p"], n[GW]["p"]), (GW, "wan:WAN")); self.assertIn(GW, (n[m(10)]["p"], n[m(11)]["p"]))

    def test_renamed_hidden_box_stays_with_one_device(self):
        i = f"d:{GW}:5"; n = {x["id"]: x for x in self.one({i: {"name": "Prise TV"}}, [cl(10, 5)])["nodes"]}
        self.assertEqual((n[i]["name"], n[m(10)]["p"]), ("Prise TV", i))

    def test_attached_to_a_hidden_box(self):
        i = f"d:{GW}:5"; n = {x["id"]: x for x in self.one({m(12): {"parent": i}}, [cl(10, 5), cl(11, 5), cl(12, 6)])["nodes"]}
        self.assertEqual((n[m(12)]["p"], n[m(12)]["how"]), (i, "manual"))

    def test_added_links(self):
        r = self.one({}, [cl(10, 1)], links={"a": {"a": GW, "b": m(10), "label": "secours"}, "b": {"a": GW, "b": "nulle part", "label": ""}})
        self.assertEqual([(l["id"], l["label"], l["how"]) for l in r["links"] if l["how"] == "manual"], [("a", "secours", "manual")])

    def test_absent_device_shown_when_placed_by_hand(self):
        n = {x["id"]: x for x in self.one({m(10): {"parent": GW}}, [{"id": m(10), "name": "vieux", "on": False}])["nodes"]}
        self.assertEqual((n[m(10)]["p"], n[m(10)]["up"]), (GW, False))
