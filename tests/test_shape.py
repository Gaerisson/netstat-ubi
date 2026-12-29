"""Forme des courbes : le choix (automatique selon le thème, ou imposé) et le tracé."""
import json
import pathlib
import subprocess
import unittest

FILE = pathlib.Path(__file__).parent.parent / "app/static/js/shape.js"


def run(code):
    out = subprocess.run(["node", "--input-type=module"], input=FILE.read_text("utf-8") + "\nconsole.log(JSON.stringify(" + code + "));",
                         capture_output=True, text=True, encoding="utf-8", timeout=20)
    if out.returncode:
        raise AssertionError(out.stderr[-400:])
    return json.loads(out.stdout)


class Shape(unittest.TestCase):
    def test_automatic_follows_the_theme(self):
        self.assertEqual(run('[shape("", "abysse"), shape("", "neon"), shape("", "braise"), shape("", "givre"), shape("", "autre")]'),
                         ["smooth", "steps", "bars", "line", "smooth"])

    def test_a_choice_wins_over_the_theme_and_an_unknown_one_is_ignored(self):
        self.assertEqual(run('[shape("bars", "abysse"), shape("<x>", "neon")]'), ["bars", "steps"])

    def test_line_and_steps_go_through_every_point(self):
        self.assertEqual(run('[trace("line", [[0, 5], [10, 1]]), trace("steps", [[0, 5], [10, 1]])]'), ["M0 5L10 1", "M0 5H10V1"])

    def test_smooth_never_goes_beyond_the_points(self):
        ys = run('trace("smooth", [[0, 0], [10, 0], [20, 50], [30, 50]]).match(/-?[\\d.]+/g).map(Number).filter((v, i) => i % 2)')
        self.assertTrue(min(ys) >= 0 and max(ys) <= 50, ys)

    def test_bars_keep_the_highest_value_when_points_are_too_close(self):
        # 300 points sur 300 pixels : des barres d'au moins 5 px, et la pointe (y = 2) reste visible
        d = run('columns(Array.from({ length: 300 }, (_, i) => [i, i === 150 ? 2 : 80]), 100)')
        self.assertLessEqual(d.count("M"), 60)
        self.assertIn("V2", d)

    def test_bars_below_the_axis_keep_the_lowest_point(self):
        d = run('columns([[0, 110], [1, 140], [2, 105]], 100)')
        self.assertIn("V140", d)

    def test_a_single_point_draws_one_bar(self):
        self.assertEqual(run('columns([[50, 20]], 100)').count("M"), 1)
