"""Lecture au fil de l'eau d'une capture pcap ou pcapng."""
import struct

PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1), b"\xa1\xb2\xc3\xd4": (">", 1), b"\x4d\x3c\xb2\xa1": ("<", 1000), b"\xa1\xb2\x3c\x4d": (">", 1000)}
LATE = 2 ** 62


class Bad(ValueError):
    def __init__(self):
        super().__init__("format")


class Reader:
    """push() rend les paquets complets : (place dans le fichier, longueur gardée, longueur réelle, temps en µs, lien, octets)."""

    def __init__(self, most=262144):
        self.most, self.fmt, self.cut, self.dead = most, None, False, False
        self.buf, self.base, self.skip = bytearray(), 0, 0
        self.order, self.div, self.link, self.ifs, self.last = "<", 1, 1, [], 0

    def push(self, data):
        if self.dead:
            return []
        if self.skip:
            n = min(self.skip, len(data))
            self.skip -= n
            self.base += n
            data = data[n:]
        self.buf += data
        out, at = [], 0
        if not self.fmt:
            at = self._head()
        if self.fmt:
            at = (self._pcap if self.fmt == "pcap" else self._ng)(out, at)
            del self.buf[:at]
            self.base += at
        if self.dead:
            self.buf.clear()
        return out

    def end(self):
        if not self.fmt:
            raise Bad
        self.cut = self.cut or bool(self.buf) or self.skip > 0

    def _head(self):
        b = bytes(self.buf[:4])
        if len(b) < 4:
            return 0
        if b == b"\n\r\r\n":
            self.fmt = "pcapng"
            return 0
        if b not in PCAP:
            raise Bad
        if len(self.buf) < 24:
            return 0
        self.order, self.div = PCAP[b]
        self.link = struct.unpack_from(self.order + "I", self.buf, 20)[0] & 0xffff
        self.fmt = "pcap"
        return 24

    def _stop(self):
        self.dead = self.cut = True

    def _pcap(self, out, at):
        buf, n, head = self.buf, len(self.buf), struct.Struct(self.order + "IIII")
        while n - at >= 16:
            s, f, cap, wire = head.unpack_from(buf, at)
            if cap > self.most:
                self._stop()
                break
            if n - at - 16 < cap:
                break
            at += 16
            out.append((self.base + at, cap, max(cap, wire), s * 1000000 + f // self.div, self.link, bytes(buf[at:at + cap])))
            at += cap
        return at

    def _ng(self, out, at):
        buf, n = self.buf, len(self.buf)
        while n - at >= 12:
            shb = buf[at:at + 4] == b"\n\r\r\n"
            if shb:
                self.order = "<" if buf[at + 8:at + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                if buf[at + 8:at + 12] not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                    self._stop()
                    break
            kind, size = struct.unpack_from(self.order + "II", buf, at)
            if size < 12 or size % 4:
                self._stop()
                break
            if not shb and kind not in (1, 3, 6):
                self.skip = max(0, size - (n - at))
                at = min(n, at + size)
                if self.skip:
                    break
                continue
            if size > self.most + 65536:
                self._stop()
                break
            if n - at < size:
                break
            if shb:
                self.ifs = []
            elif not self._block(out, kind, at + 8, at + size - 4):
                self._stop()
                break
            at += size
        return at

    def _block(self, out, kind, a, z):
        o, buf = self.order, self.buf
        if kind == 1:
            if z - a < 8 or len(self.ifs) >= 4096:
                return False
            self.ifs.append((struct.unpack_from(o + "H", buf, a)[0], self._unit(a + 8, z)))
            return True
        if kind == 3:
            if z - a < 4 or not self.ifs:
                return False
            wire, = struct.unpack_from(o + "I", buf, a)
            a += 4
            cap, ts, link = min(wire, z - a), self.last, self.ifs[0][0]
        else:
            if z - a < 20:
                return False
            i, hi, lo, cap, wire = struct.unpack_from(o + "IIIII", buf, a)
            a += 20
            if i >= len(self.ifs) or cap > z - a:
                return False
            link, unit = self.ifs[i]
            ts = self.last = min(LATE, (hi << 32 | lo) * 1000000 // unit)
        if cap > self.most:
            return False
        out.append((self.base + a, cap, max(cap, wire), ts, link, bytes(buf[a:a + cap])))
        return True

    def _unit(self, a, z):
        """Nombre de pas d'horloge par seconde, d'après les options de l'interface."""
        while z - a >= 4:
            k, n = struct.unpack_from(self.order + "HH", self.buf, a)
            if not k:
                break
            if k == 9 and n == 1 and z - a > 4:
                v = self.buf[a + 4]
                return 2 ** min(v & 127, 63) if v & 128 else 10 ** min(v, 18)
            a += 4 + n + -n % 4
        return 1000000
