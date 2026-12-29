import os, tempfile, unittest
from app.images import CAP, Images
from app.net import HttpError

PNG = b"\x89PNG\r\n\x1a\n" + b"x" * 40


class Pictures(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.dir, self.now, self.asked, self.answer = os.path.join(d.name, "img"), 1000.0, [], PNG
        self.i = self.make()

    def make(self): return Images(self.dir, fetch=self.fetch, clock=lambda: self.now)

    def fetch(self, path):
        self.asked.append(path)
        if isinstance(self.answer, Exception): raise self.answer
        return self.answer

    def test_known_addresses_only(self):
        self.assertEqual((self.i.get("dev", "12"), self.i.get("asn", "64500")), (PNG, PNG))
        self.assertEqual(self.asked, ["/fingerprint/0/12_101x101.png", "/asn/64500_101x101.png"])
        for kind, n in (("dev", "../1"), ("dev", ""), ("dev", "1" * 11), ("dev", "٣"), ("other", "1"), ("asn", "1.png")):
            self.assertIsNone(self.i.get(kind, n))
        self.assertEqual(len(self.asked), 2)

    def test_kept_on_disk(self):
        self.i.get("dev", "12"); self.assertEqual((self.make().get("dev", "12"), len(self.asked)), (PNG, 1))

    def test_something_else_than_a_picture_is_refused(self):
        for bad in (b"<html>", b"", PNG + b"x" * CAP):
            self.answer = bad; self.i = self.make(); self.assertIsNone(self.i.get("dev", "7"), bad[:8])

    def test_an_unknown_picture_is_asked_again_a_day_later(self):
        self.answer = HttpError(404)
        self.i.get("dev", "1"); self.i.get("dev", "1"); self.assertEqual(len(self.asked), 1)
        self.now += 86401; self.answer = PNG; self.assertEqual(self.i.get("dev", "1"), PNG)

    def test_without_internet_the_page_does_not_wait_for_each_picture(self):
        self.answer = OSError("coupé")
        for n in ("1", "2", "3"): self.assertIsNone(self.i.get("dev", n))
        self.assertEqual(len(self.asked), 1)
        self.now += 61; self.answer = PNG; self.assertEqual(self.i.get("dev", "2"), PNG)

    def test_an_unwritable_folder_still_shows_the_picture(self):
        with open(self.dir, "w"): pass
        self.assertEqual(self.i.get("dev", "12"), PNG)
