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

    def test_stacks_hold_no_setting(self):
        """Tout se règle dans la page : une stack ne porte que l'heure et les ports, et aucun nom propre à une installation."""
        for name in ("compose.yml", "portainer.yml"):
            with self.subTest(name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertEqual(set(re.findall(r"\$\{(\w+)", text)) - {"TZ", "WEB_PORT", "SYSLOG_PORT"}, set())
                self.assertEqual(re.findall(r"^    environment:\n((?:      .*\n)+)", text, re.M), ["      TZ: ${TZ:-Europe/Paris}\n"])
                self.assertNotIn("netlive", text)


if __name__ == "__main__":
    unittest.main()
