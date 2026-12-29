import socket, struct, threading, unittest
from app.names import Names, ask


def answer(q, name=None, code=0):
    head = q[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, 1 if name else 0, 0, 0)
    if not name: return head + q[12:]
    host = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return head + q[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 60, len(host)) + host


class Ask(unittest.TestCase):
    def server(self, reply):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); self.addCleanup(s.close)
        self.got = []
        def run():
            q, a = s.recvfrom(512); self.got.append(q)
            for r in reply(q): s.sendto(r, a)
        t = threading.Thread(target=run, daemon=True); t.start(); self.addCleanup(t.join, 2)
        return s.getsockname()

    def test_the_name_of_an_address(self):
        a = self.server(lambda q: [answer(q, "nas.home.arpa")])
        self.assertEqual(ask("192.0.2.30", a), "nas.home.arpa")
        self.assertIn(b"\x0230\x012\x010\x03192\x07in-addr\x04arpa\0", self.got[0])

    def test_no_name(self):
        self.assertEqual(ask("192.0.2.30", self.server(lambda q: [answer(q, code=3)])), "")

    def test_an_answer_to_another_question_is_ignored(self):
        a = self.server(lambda q: [bytes([q[0] ^ 1]) + answer(q, "faux")[1:], answer(q, "vrai")])
        self.assertEqual(ask("192.0.2.30", a), "vrai")

    def test_silence(self):
        with self.assertRaises(OSError): ask("192.0.2.30", self.server(lambda q: []), .1)


class Cache(unittest.TestCase):
    def setUp(self):
        self.now, self.asked, self.table = 0.0, [], {"192.0.2.1": "Box.lan", "192.0.2.2": ""}
        self.n = Names(self.reply, lambda: self.now)

    def reply(self, ip, server):
        self.asked.append((ip, server))
        if server == "mort": raise OSError
        return self.table.get(ip, "")

    def test_short_name_kept_an_hour(self):
        self.n.refresh(["192.0.2.1", "192.0.2.2"], ["a"]); self.n.refresh(["192.0.2.1", "192.0.2.2"], ["a"])
        self.assertEqual((self.n.all(), len(self.asked)), ({"192.0.2.1": "Box"}, 2))
        self.now = 3601; self.table["192.0.2.1"] = ""; self.n.refresh(["192.0.2.1"], ["a"]); self.assertEqual(self.n.all(), {})

    def test_next_server_when_the_first_knows_nothing(self):
        self.n = Names(lambda ip, s: self.asked.append(s) or ("pc" if s == "b" else ""), lambda: self.now)
        self.n.refresh(["192.0.2.1"], ["a", "b"]); self.assertEqual((self.n.all(), self.asked), ({"192.0.2.1": "pc"}, ["a", "b"]))

    def test_a_silent_server_is_left_alone(self):
        ips = [f"192.0.2.{i}" for i in range(1, 9)]
        self.n.refresh(ips, ["mort", "a"]); self.assertEqual(sum(s == "mort" for _, s in self.asked), 2); self.assertEqual(self.n.all(), {"192.0.2.1": "Box"})
        self.asked.clear(); self.n = Names(self.reply, lambda: self.now); self.n.refresh(ips, ["mort"]); self.n.refresh(ips, ["mort"])
        self.assertEqual(len(self.asked), 2)
        self.now = 601; self.n.refresh(ips, ["a"]); self.assertEqual(self.n.all(), {"192.0.2.1": "Box"})

    def test_local_addresses_only_and_a_few_at_a_time(self):
        self.n.refresh(["198.18.0.1", "8.8.8.8", "", "x"], ["a"]); self.assertEqual([i for i, _ in self.asked if i == "8.8.8.8"], [])
        self.asked.clear(); self.n.refresh([f"192.168.9.{i}" for i in range(200)], ["a"]); self.assertEqual(len(self.asked), 40)

    def test_a_numbered_or_odd_name_is_not_a_name(self):
        self.table = {"192.0.2.1": "192-0-2-1.isp.example", "192.0.2.2": "192.0.2.2", "192.0.2.3": "<b>.lan", "192.0.2.4": "cam_1.lan"}
        self.n.refresh(list(self.table), ["a"]); self.assertEqual(self.n.all(), {"192.0.2.4": "cam_1"})
