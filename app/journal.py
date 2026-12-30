"""Ce qui a été demandé aux services depuis l'outil, gardé d'un démarrage à l'autre."""
import json
import os
import threading
import time

KEEP = 200


class Deeds:
    def __init__(self, path, clock=time.time):
        self.path, self.clock, self.m = path, clock, threading.Lock()
        try:
            with open(path, encoding="utf8") as f:
                self.rows = [e for e in json.load(f) if isinstance(e, dict)][-KEEP:]
        except (OSError, ValueError, TypeError):
            self.rows = []

    def add(self, who, src, verb, name, why=""):
        with self.m:
            self.rows = [*self.rows, {"at": int(self.clock()), "who": who, "src": src, "verb": verb, "name": name, "ok": not why, "why": why}][-KEEP:]
            tmp = self.path + ".tmp"
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf8") as f:
                json.dump(self.rows, f, ensure_ascii=False)
            os.replace(tmp, self.path)

    def list(self, n=30):
        with self.m:
            return self.rows[:-n - 1:-1]
