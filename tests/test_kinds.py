import unittest
from app.kinds import TYPES, kind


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

    def test_never_invented(self):
        for c in ({}, {"name": "Zorglub", "oui": "Intercarte"}, {"name": None, "model": 12}):
            self.assertEqual(kind(c), ("", ""))
        self.assertEqual(len(TYPES), len(set(TYPES)))
