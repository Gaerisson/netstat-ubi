import unittest
from app.parse import parse
from tests.test_parse import ALLOW, BLOCK, DNAT


class Wan(unittest.TestCase):
    def test_internet_side_interface_is_kept(self):
        self.assertEqual(parse(ALLOW, 1.8e9)["w"], "eth6")
        self.assertEqual(parse(BLOCK.replace("LAN_WAN", "WAN_LOCAL").replace("IN=br0 OUT=eth6", "IN=eth1 OUT="), 1.8e9)["w"], "eth1")
        self.assertEqual(parse(DNAT.replace("IN=br0", "IN=eth1"), 1.8e9)["w"], "eth1")

    def test_local_traffic_has_no_internet_interface(self):
        self.assertEqual(parse(DNAT, 1.8e9)["w"], "")
        self.assertEqual(parse(BLOCK.replace("LAN_WAN", "LAN_LOCAL"), 1.8e9)["w"], "")
