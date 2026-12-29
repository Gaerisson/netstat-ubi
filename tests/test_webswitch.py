"""Switchs sans SNMP : lecture de leur page web, sans jamais rien y modifier."""
import hashlib, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from app.net import HttpError, code
from app.modules import webswitch
from app.modules.webswitch import WebSwitch, digest, model

LOGIN = "<title>NETGEAR %s</title><input type=hidden id='rand' value='897006492' disabled>"
HI = 2 ** 32


def status_page(ports):
    """`ports` : (numéro, nom, état, vitesse)."""
    row = ('<tr class="portID"><td class="def firstCol"><input type="checkbox" name="port1"></td><td class="def" sel="text">%d <input type="hidden" value="%d"> </td>'
           '<td class="def" sel="input">%s</td><td class="def" sel="text">%s <input type="hidden" value="x"></td><td class="def" sel="select">Auto <input type="hidden" value="1"></td>'
           '<td class="def" sel="text">%s <input type="hidden" value="x"></td><td class="def" sel="select">Disable</td><td class="def" sel="text">16349</td></tr>')
    return "<table>" + "".join(row % (n, n, *rest) for n, *rest in ports) + "</table>"


def ev2_status(up=("Up", "1000M")):
    return status_page([(1, "Salon &amp; TV", *up), (2, "", "Down", "No Speed")])


def stats_page(ports):
    """`ports` : (numéro, reçu, émis, erreurs)."""
    pair = lambda n: '<input type="hidden" value="%d"> <input type="hidden" value="%d">' % divmod(n, HI)
    row = lambda i, r, t, c: ('<tr class="portID" name="portID"> <td class="def firstCol" sel="text">%d</td> <td class="def" sel="text"> </td> %s <td>%d </td> %s <td>%d </td> %s '
                              % (i, pair(r), r % HI, pair(t), t % HI, pair(c)))
    return "<table>" + "".join(row(*p) for p in ports) + "</table>"


def ev2_stats(rx, tx, crc=0):
    return stats_page([(1, rx, tx, crc), (2, 0, 0, 0)])


INFO = """<table><tr><td>Product Name</td><td>%s</td></tr><tr><td>Switch-Name</td><td><input type= 'text' name='switch_name' id='switch_name' value='baie'></td></tr>
<tr><td>MAC-Adresse</td><td>02:00:5E:00:00:0A</td></tr></table><input type="hidden" name='hash' id='hash' value='abc123'>"""


class Site:
    """Page d'un switch : `pages[(méthode, chemin)]` = texte ou fonction ; tout le reste répond 404."""
    def __init__(self, login, pages, password="secret", cookie="SID", action="/login.cgi", field="password", want=None):
        self.login, self.pages, self.cookie, self.action, self.field = login, pages, cookie, action, field
        self.want = want or hashlib.md5(webswitch.merge(password, "897006492").encode()).hexdigest()
        self.cookies, self.seen, self.live, self.n = {}, [], "", 0

    def send(self, method, path, body=None, headers=None):
        self.cookies, p = {}, urlsplit(path).path
        self.seen.append((method, p))
        form = {k: v[0] for k, v in parse_qs((body or b"").decode()).items()}
        if method == "POST" and p == self.action:
            if form.get(self.field) != self.want:
                return self.login.encode()
            self.n += 1
            self.live = "s%d" % self.n
            self.cookies = {self.cookie: self.live}
            return b"<html>ok</html>"
        if p in ("/", "/login.cgi", "/logon.htm"):
            return self.login.encode()
        page = self.pages.get((method, p))
        if page is None:
            raise HttpError(404)
        if not self.live or "%s=%s" % (self.cookie, self.live) not in (headers or {}).get("Cookie", ""):
            return self.login.encode()
        return (page(form) if callable(page) else page).encode()

    def close(self):
        pass


def http(site):
    """La même page derrière un vrai serveur HTTP ; rend celui-ci."""
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            status, d = 200, b""
            with lock:
                try:
                    d = site.send(self.command, self.path, self.rfile.read(int(self.headers.get("Content-Length") or 0)), dict(self.headers))
                except HttpError as x:
                    status = x.status
                cookies = dict(site.cookies)
            self.send_response(status)
            for c in cookies.items():
                self.send_header("Set-Cookie", "%s=%s; path=/" % c)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(d)))
            self.end_headers()
            self.wfile.write(d)

        do_POST = do_GET

        def log_message(self, *a):
            pass
    lock = threading.Lock()
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def ev2(rx=7 * HI + 5, tx=1000, crc=3, **k):
    return Site(LOGIN % "GS105Ev2", {("GET", "/status.cgi"): ev2_status(), ("GET", "/portStatistics.cgi"): lambda f: ev2_stats(rx, tx, crc),
                                     ("GET", "/switch_info.cgi"): INFO % "GS105Ev2", ("GET", "/logout.cgi"): "bye"}, **k)


class TestNetgear(unittest.TestCase):
    def test_password_is_mixed_with_the_page_number(self):
        self.assertEqual(webswitch.merge("abc", "12345"), "a1b2c345")
        self.assertEqual(webswitch.merge("abcde", "12"), "a1b2cde")
        self.assertEqual(digest("abc", "12345"), hashlib.md5(b"a1b2c345").hexdigest())

    def test_ports_name_and_model(self):
        s = WebSwitch(ev2(), "secret")
        s.poll()
        self.assertEqual({k: s.net[k] for k in ("name", "descr", "brand", "mac", "uptime", "neigh", "fdb")},
                         {"name": "baie", "descr": "NETGEAR GS105Ev2", "brand": "Netgear", "mac": "02:00:5e:00:00:0a", "uptime": None, "neigh": [], "fdb": {}})
        self.assertEqual(s.net["ports"], [
            {"i": 1, "name": "Salon & TV", "label": "1", "up": True, "speed": 1000, "poe": None, "down": None, "upl": None, "errors": 3, "lag": False, "power": None},
            {"i": 2, "name": "2", "label": "2", "up": False, "speed": None, "poe": None, "down": None, "upl": None, "errors": 0, "lag": False, "power": None}])

    def test_rates_come_from_the_second_reading(self):
        site = ev2()
        s = WebSwitch(site, "secret")
        with mock.patch.object(webswitch.time, "monotonic", side_effect=[100.0, 110.0, 120.0]):
            s.poll()
            site.pages["GET", "/portStatistics.cgi"] = ev2_stats(7 * HI + 5 + 12_500_000, 1000 + 1_250_000)
            s.poll()
            self.assertEqual((s.net["ports"][0]["upl"], s.net["ports"][0]["down"]), (10.0, 1.0))
            site.pages["GET", "/portStatistics.cgi"] = ev2_stats(5, 5)      # compteurs remis à zéro
            s.poll()
            self.assertEqual((s.net["ports"][0]["upl"], s.net["ports"][0]["down"]), (None, None))

    def test_one_session_is_kept_then_renewed_when_refused(self):
        site = ev2()
        s = WebSwitch(site, "secret")
        s.poll()
        s.poll()
        self.assertEqual(site.n, 1)
        site.live = ""                      # session périmée côté switch
        s.poll()
        self.assertEqual((site.n, len(s.net["ports"])), (2, 2))

    def test_wrong_password_is_tried_once(self):
        site = ev2()
        with self.assertRaises(Exception) as x:
            WebSwitch(site, "faux").poll()
        self.assertEqual(code(x.exception), "auth")
        self.assertEqual(sum(m == "POST" for m, _ in site.seen), 1)

    def test_session_is_closed_at_the_end(self):
        site = ev2()
        s = WebSwitch(site, "secret")
        s.quit()
        self.assertEqual(site.seen, [])
        s.poll()
        s.quit()
        self.assertEqual(site.seen[-1], ("GET", "/logout.cgi"))

    def test_older_models_in_another_language(self):
        stats = ("<tr class=\"portID\"><td class=\"def firstCol\">1</td><td></td><input type='hidden' name='rxPkt' value='0000000F6B990000'><td></td>"
                 "<input type='hidden' name='txpkt' value='000000C5C3FD0000'><td></td><input type='hidden' name='crcPkt' value='0000000A'>"
                 "<tr class=\"portID\"><td class=\"def firstCol\">2</td><input type='hidden' name='rxPkt' value='0'><input type='hidden' name='txpkt' value='0'><input type='hidden' name='crcPkt' value='0'>")
        row = ('<tr class="portID"><td><input type="checkbox" name="port1"></td><td sel="text">%d <input type="hidden" value="%d"></td><td sel="text">%s <input type="hidden" value="x"></td>'
               '<td sel="select">Auto <input type="hidden" value="1"></td><td sel="text">%s <input type="hidden" value="x"></td><td sel="select">Deaktiviert</td>')
        status = row % (1, 1, "Aktiv", "100M") + row % (2, 2, "Inaktiv", "Nicht verbunden")
        with_hash = lambda page: lambda f: page if f.get("hash") == "abc123" else "<html></html>"
        site = Site(LOGIN % "GS108Ev3", {("GET", "/switch_info.htm"): INFO % "GS108Ev3", ("POST", "/portStatistics.cgi"): with_hash(stats),
                                         ("POST", "/status.htm"): with_hash(status), ("POST", "/logout.cgi"): "bye"}, cookie="GS108SID")
        s = WebSwitch(site, "secret")
        with mock.patch.object(webswitch.time, "monotonic", side_effect=[100.0, 110.0]):
            s.poll()
            site.pages["POST", "/portStatistics.cgi"] = with_hash(stats.replace("0000000F6B990000", "%016X" % (0xF6B990000 + 1_250_000)))
            s.poll()
        a, b = s.net["ports"]
        self.assertEqual((a["up"], a["speed"], a["name"], a["errors"], a["upl"], a["down"]), (True, 100, "1", 10, 1.0, 0.0))
        self.assertEqual((b["up"], b["speed"]), (False, None))
        s.quit()
        self.assertEqual(site.seen[-1], ("POST", "/logout.cgi"))

    def test_card_pages(self):
        card = ('<li class="list_item index_li"><span class="padding_r_18 pull-right"><span>%s</span></span><input type="hidden" class="port" value="%d"><span>%d</span>'
                '<input type="hidden" class="portName" value="%s"><input type="hidden" class="Speed" value="1"><input type="hidden" class="LinkedSpeed" value="%s"></li>')
        head = ('<input type="hidden" id="prctName" value="GS308EP" /><input id="switchName" name=\'switch_name\' value="etage" type="text">'
                '<div class="hid_info_title"><span>ml678</span></div><div><span>02:00:5E:00:00:0B</span></div>')
        nums = lambda *v: "".join('<input type="hidden" value="%d"> ' % n for n in v)
        stats = "<ul><li><span>ml578</span></li><li><span>1</span><span></span></li>" + nums(1, 5, 0, 9, 0, 2) + "<li><span>2</span></li>" + nums(0, 0, 0, 0, 0, 0) + "</ul>"
        site = Site(LOGIN % "GS308EP", {("GET", "/dashboard.cgi"): head + card % ("UP", 1, 1, "Borne", "1000M full") + card % ("AVAILABLE", 2, 2, "", "No Speed"),
                                        ("GET", "/portStatistics.cgi"): stats})
        s = WebSwitch(site, "secret")
        s.poll()
        self.assertEqual((s.net["name"], s.net["mac"], s.net["descr"]), ("etage", "02:00:5e:00:00:0b", "NETGEAR GS308EP"))
        self.assertEqual([(p["i"], p["name"], p["up"], p["speed"], p["errors"]) for p in s.net["ports"]], [(1, "Borne", True, 1000, 2), (2, "2", False, None, 0)])

    def test_ten_gigabit_models(self):
        status = ('<tr class="portID"><td><input type="checkbox"><input type="hidden" name="Gambit" value="g"></td><td sel="text">1 <input type="hidden" name="PORT_NO" value="1"></td>'
                  '<td sel="input">NAS</td><td sel="plain">Up</td><td sel="select">Auto</td><td sel="plain">10G</td><td sel="select">Disable</td>')
        stats = '<tr class="portID"><td>1</td><td>554000</td><td>299600000</td><td>4</td>'
        info = '<tr><td>Product Name</td><td>GS110EMX</td></tr><tr><td>MAC Address</td><td>02:00:5E:00:00:0C</td></tr>'

        class Emx(Site):
            def send(self, method, path, body=None, headers=None):
                if path.startswith("/iss/") and parse_qs(urlsplit(path).query).get("Gambit") != ["jeton"]:
                    return self.login.encode()
                out = super().send(method, path, body, headers)
                if (method, path) == ("POST", "/homepage.html") and self.live:
                    self.live, self.cookies = "jeton", {}
                    return b'<input type="hidden" name="Gambit" value="jeton">'
                return out
        site = Emx(LOGIN % "GS110EMX", {("GET", "/iss/specific/" + k): v for k, v in
                                        (("interface_stats.html", stats), ("port_settings.html", status), ("sysInfo.html", info), ("logout.html", "bye"))},
                   cookie="gambitCookie", action="/homepage.html", field="LoginPassword")
        s = WebSwitch(site, "secret")
        s.poll()
        self.assertEqual((s.net["mac"], [(p["i"], p["name"], p["up"], p["speed"], p["errors"]) for p in s.net["ports"]]), ("02:00:5e:00:00:0c", [(1, "NAS", True, 10000, 4)]))
        s.quit()
        self.assertEqual(site.seen[-1], ("GET", "/iss/specific/logout.html"))

    def test_unknown_pages_say_so(self):
        for site in (Site("<html>Bonjour</html>", {}), Site(LOGIN % "GS999X", {("GET", "/switch_info.htm"): INFO % "GS999X"})):
            with self.assertRaises(Exception) as x:
                WebSwitch(site, "secret").poll()
            self.assertEqual(code(x.exception), "parse")

    def test_model_is_read_without_signing_in(self):
        site = ev2()
        self.assertEqual(model(site), "NETGEAR GS105Ev2")
        self.assertEqual([m for m, _ in site.seen if m != "GET"], [])
        self.assertIsNone(model(Site("<title>Mon NAS</title>", {})))


TP_LOGIN = '<title>TL-SG108E</title><form action="/logon.cgi" method="post"></form><script>var logonInfo = new Array(\n%d,\n0,0);\nvar errType = %d;</script>'


class Tp(Site):
    def __init__(self, pages, cookie=True):
        super().__init__(TP_LOGIN % (1, 1), pages, cookie="H_P_SSID")
        self.use = cookie

    def send(self, method, path, body=None, headers=None):
        if (method, path) == ("POST", "/logon.cgi"):
            self.seen.append((method, path))
            self.cookies, f = {}, {k: v[0] for k, v in parse_qs(body.decode()).items()}
            if f != {"username": "admin", "password": "secret", "logon": "Login"}:
                return (TP_LOGIN % (1, 1)).encode()
            self.n, self.live = self.n + 1, "tp"
            self.cookies = {"H_P_SSID": "tp"} if self.use else {}
            return (TP_LOGIN % (0, 0)).encode()
        if not self.use and self.live:
            headers = {"Cookie": "H_P_SSID=tp"}         # le switch reconnaît l'adresse, pas un cookie
        return super().send(method, path, body, headers)


SYS = "<script>var info_ds = {\ndescriStr:[\n'bureau'\n],\nmacStr:[\n'02:00:5E:00:00:0D'\n],\nfirmwareStr:['1.0.0'],\nhardwareStr:[\n'TL-SG108E 6.0'\n]\n};</script>"
SMALL = {("GET", "/SystemInfoRpm.htm"): SYS,
         ("GET", "/PortSettingRpm.htm"): "<script>var max_port_num = 3;\nvar all_info = {\nstate:[1,1,0,0,0],\ntrunk_info:[0,0,0,0,0],\nspd_cfg:[1,1,1,0,0],\nspd_act:[6,0,5,0,0]\n};</script>",
         ("GET", "/PortStatisticsRpm.htm"): "<script>var max_port_num = 3;\nvar all_info = {\nstate:[1,1,0,0,0],\nlink_status:[6,0,5,0,0],\npkts:[10,1,20,2,0,0,0,0,5,0,5,0,0,0]\n};</script>",
         ("GET", "/Logout.htm"): "bye"}


class TestTpLink(unittest.TestCase):
    def test_ports_without_rates(self):
        for cookie in (True, False):
            s = WebSwitch(Tp(SMALL, cookie), "secret", "admin")
            s.poll()
            s.poll()
            self.assertEqual((s.net["name"], s.net["descr"], s.net["brand"], s.net["mac"]), ("bureau", "TL-SG108E 6.0", "TP-Link", "02:00:5e:00:00:0d"))
            self.assertEqual([(p["i"], p["up"], p["speed"], p["errors"], p["down"], p["upl"]) for p in s.net["ports"]],
                             [(1, True, 1000, 3, None, None), (2, False, None, 0, None, None), (3, True, 100, 0, None, None)])
            self.assertEqual(s.agent.n, 1)

    def test_larger_models_use_a_flat_list(self):
        pages = {**SMALL, ("GET", "/PortSettingRpm.htm"): '<script>var max_port_num = 2; var tmp_info = "0 1 1 6 0 0 0 1 1 3 0 0 ";</script>',
                 ("GET", "/PortStatisticsRpm.htm"): '<script>var max_port_num = 2; var tmp_info = "1 6 9 1 9 1 1 3 9 0 9 0 0 0";</script>'}
        s = WebSwitch(Tp(pages), "secret", "admin")
        s.poll()
        self.assertEqual([(p["speed"], p["errors"]) for p in s.net["ports"]], [(1000, 2), (10, 0)])

    def test_wrong_password_and_logout(self):
        with self.assertRaises(Exception) as x:
            WebSwitch(Tp(SMALL), "faux", "admin").poll()
        self.assertEqual(code(x.exception), "auth")
        site = Tp(SMALL)
        s = WebSwitch(site, "secret", "admin")
        s.poll()
        s.quit()
        self.assertEqual(site.seen[-1], ("GET", "/Logout.htm"))
        self.assertEqual(model(Tp(SMALL)), "TP-Link TL-SG108E")


if __name__ == "__main__":
    unittest.main()
