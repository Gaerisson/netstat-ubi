"""Petit courtier MQTT 3.1.1 local, pour la démo et les tests : il retient ce qu'il reçoit et ne relaie rien."""
import socket, threading


def _word(b): return len(b).to_bytes(2, "big") + b


def _size(n):
    out = bytearray()
    while True:
        n, d = divmod(n, 128)
        out.append(d | (128 if n else 0))
        if not n:
            return bytes(out)


class Broker:
    def __init__(self, user=None, password=None, port=0, tls=None, refuse=0, slow=False):
        self.login = (user, password) if user is not None else None
        self.tls, self.refuse, self.slow = tls, refuse, slow
        self.seen, self.retained, self.connects, self.subs, self.ends, self.pings = [], {}, [], [], [], 0
        self.live, self.lock = set(), threading.Lock()
        self.srv = socket.create_server(("127.0.0.1", port))
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                s, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(s,), daemon=True).start()

    def _serve(self, s):
        will, clean, f = None, False, None
        try:
            if self.tls:
                s = self.tls.wrap_socket(s, server_side=True)
            f = s.makefile("rb")
            while (h := f.read(1)):
                n = shift = 0
                while True:
                    d = f.read(1)[0]
                    n |= (d & 127) << shift
                    shift += 7
                    if d < 128:
                        break
                b, kind = f.read(n), h[0] >> 4
                if kind == 1:
                    will = self._connect(s, b)
                    if will is False:
                        return
                elif kind == 3:
                    k = int.from_bytes(b[:2], "big")
                    self._keep(b[2:2 + k].decode(), b[2 + k:], bool(h[0] & 1))
                elif kind == 8:
                    k = int.from_bytes(b[2:4], "big")
                    self.subs.append(b[4:4 + k].decode())
                    s.sendall(b"\x90\x03" + b[:2] + b"\x00")
                elif kind == 12:
                    self.pings += 1
                    s.sendall(b"\xd0\x00")
                elif kind == 14:
                    clean = True
                    return
        except (OSError, IndexError, ValueError):
            pass
        finally:
            self.live.discard(s)
            if will and not clean:
                self._keep(*will, True)
            self.ends.append("clean" if clean else "cut")
            if f:
                f.close()
            s.close()

    def _connect(self, s, b):
        i = 10
        def take():
            nonlocal i
            k = int.from_bytes(b[i:i + 2], "big")
            i += 2 + k
            return b[i - k:i]
        flags, client = b[7], take().decode()
        will = (take().decode(), take()) if flags & 4 else None
        user = take().decode() if flags & 128 else None
        password = take().decode() if flags & 64 else None
        self.connects.append({"client": client, "user": user, "password": password, "will": will, "level": b[6], "name": b[2:6], "flags": flags, "keep": int.from_bytes(b[8:10], "big")})
        code = self.refuse or (5 if self.login and (user, password) != self.login else 0)
        if not code:
            self.live.add(s)
        ack = bytes((0x20, 2, 0, code))
        if self.slow:  # une réponse coupée en morceaux
            for x in ack:
                s.sendall(bytes((x,)))
        else:
            s.sendall(ack)
        return False if code else will

    def _keep(self, topic, payload, retain):
        with self.lock:
            self.seen.append((topic, payload, retain))
            if retain:
                if payload:
                    self.retained[topic] = payload
                else:
                    self.retained.pop(topic, None)

    def send(self, topic, payload):
        b = _word(topic.encode()) + payload
        for s in list(self.live):
            s.sendall(b"\x30" + _size(len(b)) + b)

    def cut(self):
        for s in list(self.live):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        self.srv.close()
        self.cut()
