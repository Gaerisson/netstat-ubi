"""Niveau de risque d'une connexion, calculé ici : le journal de la passerelle n'en donne pas.

Résultat : niveau (1 faible, 2 moyen, 3 élevé) suivi du code de la raison, vide quand rien n'est à signaler.
"""
ADMIN = {22, 23, 135, 139, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5901, 5985, 5986, 6379, 8006, 9200, 11211, 27017}
SHARE = {135, 139, 445}         # partage de fichiers Windows : ne doit jamais sortir vers Internet
REMOTE = {3389, 5900, 5901}


def risk(e):
    if e["b"]:
        return "1stop"
    p, way, tcp = e["p"], e["s"], e["pr"] == "TCP"
    if e["k"] != "fw" or not p:
        return "1"
    if way == "in":
        # le bureau à distance de Windows répond aussi en UDP
        return "3admin" if (tcp and p in ADMIN) or p == 3389 else "2in"
    if not tcp:
        return "1"
    if p == 23:
        return "3clear" if way == "out" else "2clear"
    if way == "out":
        if p in SHARE:
            return "3share"
        if p == 21:
            return "2clear"
        if p in REMOTE:
            return "2remote"
    return "1"
