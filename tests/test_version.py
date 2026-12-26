import pathlib
import re
import unittest

from app import VERSION

ROOT = pathlib.Path(__file__).resolve().parent.parent


class Version(unittest.TestCase):
    def test_same_everywhere(self):
        """Portainer installe la version écrite dans portainer.yml : elle doit être celle du code publié."""
        for name, image in (("compose.yml", "netstat-ubi"), ("portainer.yml", "ghcr.io/gaerisson/netstat-ubi")):
            with self.subTest(name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertEqual(re.findall(r"^\s+image: (\S+)$", text, re.M), [f"{image}:{VERSION}"])


if __name__ == "__main__":
    unittest.main()
