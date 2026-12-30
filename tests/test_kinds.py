import pathlib
import unittest
from app.kinds import TYPES, doubt, kind


class Kinds(unittest.TestCase):
    def test_manual_choice_wins(self):
        self.assertEqual(kind({"name": "iPhone", "family": "Smartphone"}, "tv"), ("tv", "manual"))
        self.assertEqual(kind({"name": "iPhone"}, "fusée"), ("phone", "guess"))     # valeur inconnue : ignorée

    def test_unifi_before_the_name(self):
        self.assertEqual(kind({"name": "PC du salon", "family": "Smart TV"}), ("tv", "unifi"))
        self.assertEqual(kind({"model": "Sonos One", "family": "Smart Home"}), ("speaker", "unifi"))

    def test_name_then_brand(self):
        for name, oui, want in (("iPhone de Zoé", "", "phone"), ("cam-jardin", "", "camera"), ("", "Espressif Inc.", "iot"), ("Salon", "Sonos, Inc.", "speaker"), ("Apple TV", "Apple", "box"),
                                ("TV_Chambre", "", "tv"), ("DiskStation", "", "nas"), ("Imprimante", "", "printer"), ("PS5", "", "console"), ("Prise lampe", "", "light"), ("PC-Bureau", "", "desktop"),
                                ("Raspberry", "", "server"), ("MacBook-Air", "", "laptop"), ("Nintendo Switch", "", "console"), ("USW Switch", "", "network")):
            self.assertEqual(kind({"name": name, "oui": oui}), (want, "guess"), name or oui)

    def test_machines_and_home_gear(self):
        for name, oui, want in (("Portail - VM", "", "vm"), ("lxc-dns", "", "vm"), ("Serveur web", "Proxmox Server Solutions GmbH", "vm"), ("", "VMware, Inc.", "vm"),
                                ("Proxmox 1", "", "hypervisor"), ("pve2", "", "hypervisor"), ("VMware ESXi", "", "hypervisor"), ("Routeur", "", "router"), ("Freebox Server", "", "router"),
                                ("Livebox-6", "", "router"), ("Freebox Player", "", "box"), ("Passerelle Zigbee", "", "hub"), ("Jeedom", "", "hub"), ("Home Assistant", "", "server"), ("Switch bureau", "", "network")):
            self.assertEqual(kind({"name": name, "oui": oui}), (want, "guess"), name or oui)

    def test_a_wrong_fingerprint_yields_to_plain_evidence(self):
        ring = {"model": "Ring Doorbell", "family": "Smart Device"}
        self.assertEqual(kind({**ring, "name": "NAS du bureau"}), ("nas", "guess"))
        self.assertEqual(kind({**ring, "name": "Hélios", "oui": "Proxmox Server Solutions GmbH"}), ("vm", "guess"))     # une carte réseau virtuelle ne ment pas
        self.assertEqual(kind({**ring, "name": "dns", "oui": "Synology Incorporated"}), ("nas", "guess"))
        self.assertEqual(kind({**ring, "name": "Entrée"}), ("camera", "unifi"))
        self.assertEqual(kind({**ring, "name": "NAS du bureau"}, "server"), ("server", "manual"))

    def test_common_short_names(self):
        for name, want in (("SW - Bureau - 10GbE", "network"), ("sw-garage", "network"), ("Wazuh-SRV", "server"), ("srv01", "server"), ("Nintendo Switch", "console"), ("PC-Bureau", "desktop")):
            self.assertEqual(kind({"name": name})[0], want, name)

    def test_server_software_in_the_name_beats_a_wrong_fingerprint(self):
        ring = {"model": "Ring Doorbell", "family": "Smart Device"}
        self.assertEqual(kind({**ring, "name": "AdGuard"}), ("server", "guess"))
        self.assertEqual(kind({**ring, "name": "AdGuard", "oui": "Proxmox Server Solutions GmbH"}), ("vm", "guess"))
        self.assertEqual(kind({"model": "Samsung TV", "name": "Plex salon"}), ("tv", "unifi"))

    def test_doubt_is_raised_with_the_other_reading(self):
        self.assertEqual(doubt({"name": "Zorglub"}), ("none", ""))
        self.assertEqual(doubt({"name": "PC du salon", "family": "Smart TV"}), ("clash", "desktop"))
        self.assertEqual(doubt({"name": "Compteur", "oui": "Espressif Inc."}), ("brand", ""))
        self.assertEqual(doubt({"name": "Meross Monitor", "family": "Smart Lighting Device", "model": "Wyze Color Bulb"}), ("", ""))     # deux objets de la maison : proches

    def test_no_doubt_when_the_proof_is_enough(self):
        ring = {"family": "Smart Device", "model": "Ring Doorbell"}
        for c in ({**ring, "name": "Helios", "oui": "Proxmox Server Solutions GmbH"}, {**ring, "name": "CAM 2"}, {"name": "iPhone de Zoé"},
                  {"name": "PC portable", "family": "Desktop"}, {"name": "Salon", "model": "Sonos One"}, {"name": "", "model": "Samsung TV"}):
            self.assertEqual(doubt(c), ("", ""), c)
        self.assertEqual(doubt({"name": "PC du salon", "family": "Smart TV"}, "tv"), ("", ""))       # choix manuel : réglé

    def test_a_vague_fingerprint_yields_to_the_name(self):
        """UniFi donne la même empreinte « Smart Device » à des objets sans rapport entre eux."""
        ring = {"family": "Smart Device", "model": "Ring Doorbell"}
        self.assertEqual(kind({**ring, "name": "Smart Plug", "oui": "Meross"}), ("plug", "guess"))
        self.assertEqual(doubt({**ring, "name": "Smart Plug", "oui": "Meross"}), ("", ""))
        self.assertEqual(doubt({**ring, "name": "Entrée", "oui": "Ring LLC"}), ("", ""))        # la marque confirme
        self.assertEqual(doubt({**ring, "name": "Entrée"}), ("vague", ""))
        self.assertEqual(doubt({"family": "Smart Device", "model": "Amazon Echo Dot", "oui": "Amazon Technologies Inc."}), ("", ""))     # même marque des deux côtés
        self.assertEqual((kind({**ring, "name": "K20", "host": "espressif"}), doubt({**ring, "name": "K20", "host": "espressif"})), (("iot", "guess"), ("vague", "camera")))

    def test_everyday_names(self):
        for name, want in (("WLED - PX2", "light"), ("PX2", "hypervisor"), ("Portier vidéo", "camera"), ("Onduleur", "iot")):
            self.assertEqual(kind({"name": name})[0], want, name)
        self.assertEqual(kind({"model": "Samsung Odyssey G7 Monitor", "family": "Smart Monitor Device"}), ("tv", "unifi"))

    def test_a_room_or_a_brand_is_not_a_type(self):
        self.assertEqual(kind({"name": "Bureau"}), ("", ""))
        self.assertEqual(kind({"model": "Wyze Color Bulb"}), ("light", "unifi"))
        self.assertEqual(kind({"model": "Wyze Cam v3"}), ("camera", "unifi"))
        self.assertEqual(kind({"name": "Meross Monitor"}), ("iot", "guess"))

    def test_the_page_names_and_draws_every_type(self):
        js = (pathlib.Path(__file__).parents[1] / "app/static/js/marks.js").read_text(encoding="utf-8")
        names = js[js.index("TYPES = ()"):].split("\n")[0]
        for t in TYPES:
            self.assertRegex(names, rf"\b{t}: ", t)
            self.assertIn(f'"d-{t}": "', js)

    def test_never_invented(self):
        for c in ({}, {"name": "Zorglub", "oui": "Intercarte"}, {"name": None, "model": 12}):
            self.assertEqual(kind(c), ("", ""))
        self.assertEqual(len(TYPES), len(set(TYPES)))
