"""Consommation par appareil, déduite des compteurs cumulés de la passerelle."""
GAP = 900               # au-delà de ce trou, on ne sait plus à quelle période rattacher l'écart
FASTEST = 12.5e9        # octets/s : au-dessus de 100 Gbit/s, c'est un compteur faux


class Meter:
    def __init__(self):
        self.last, self.at = {}, None       # (appareil, filaire ?) -> (instant, reçu, envoyé)

    def feed(self, clients, now):
        """Octets passés depuis le relevé précédent : [(appareil, reçus, envoyés)]."""
        out = []
        for c in clients:
            rx, tx = c.get("rx"), c.get("tx")
            if not c.get("id") or rx is None or tx is None:
                continue
            # le filaire et le Wi-Fi ont chacun leurs compteurs
            key = c["id"], bool(c.get("wired"))
            old = self.last.get(key)
            self.last[key] = (now, rx, tx)
            since = old[0] if old else self.at
            if since is None or not 0 < now - since <= GAP:
                continue
            if old and rx >= old[1] and tx >= old[2]:
                d = rx - old[1], tx - old[2]
            elif (c.get("uptime") if c.get("uptime") is not None else GAP * 9) <= now - since + 5:
                d = rx, tx                  # nouvelle connexion : ses compteurs sont partis de zéro depuis le relevé précédent
            else:
                continue
            if any(d) and max(d) <= FASTEST * (now - since):
                out.append((c["id"], int(d[0]), int(d[1])))
        self.at = now
        for k in [k for k, v in self.last.items() if now - v[0] > GAP]:
            del self.last[k]
        return out
