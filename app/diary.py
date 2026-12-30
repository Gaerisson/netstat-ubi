"""Ce qui arrive à l'outil lui-même : sources perdues ou revenues, connexions, réglages changés, erreurs internes."""
import json
import os
import threading
import time

KEEP, SAME, SHAPE = 2000, 600, {"at": int, "first": int, "src": str, "lvl": str, "kind": str, "d": dict, "n": int}


class Diary:
    def __init__(self, path, clock=time.time):
        self.path, self.clock, self.m, self.stale = path, clock, threading.Lock(), False
        try:
            with open(path, encoding="utf8") as f:
                self.rows = [e for e in json.load(f) if isinstance(e, dict) and all(type(e.get(k)) is t for k, t in SHAPE.items())][-KEEP:]
        except (OSError, ValueError, TypeError):
            self.rows = []

    def add(self, src, lvl, kind, d):
        """Le même événement dans les dix minutes est compté, sans nouvelle ligne ni écriture : une rafale d'essais ne doit rien user."""
        now = int(self.clock() * 1000)
        with self.m:
            for i in range(len(self.rows) - 1, -1, -1):
                e = self.rows[i]
                if e["at"] < now - SAME * 1000:
                    break
                if (e["src"], e["lvl"], e["kind"], e["d"]) == (src, lvl, kind, d):
                    self.rows.append({**self.rows.pop(i), "at": now, "n": e["n"] + 1})
                    self.stale = True
                    return
            self.rows = [*self.rows, {"at": now, "first": now, "src": src, "lvl": lvl, "kind": kind, "d": d, "n": 1}][-KEEP:]
            self._write()

    def save(self):
        with self.m:
            if self.stale:
                self._write()

    def _write(self):
        tmp = self.path + ".tmp"
        try:
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf8") as f:
                json.dump(self.rows, f, ensure_ascii=False)
            os.replace(tmp, self.path)
            self.stale = False
        except OSError:         # disque plein : le journal reste lisible en mémoire
            self.stale = True

    def list(self, n=1000):
        with self.m:
            return self.rows[:-n - 1:-1]
