"""Certificats jetables pour les tests, fabriqués par la commande openssl."""
import atexit, functools, os, shutil, subprocess, tempfile
from pathlib import Path

VALID, EXPIRED = "valid", "expired"
READY = bool(shutil.which("openssl"))
CONF = "[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\nserial=serial\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n[req]\ndistinguished_name=n\nprompt=no\n[n]\nCN=demo.test\n"


@functools.cache
def chain(which):
    """Chemin d'un fichier PEM : la clé et son certificat auto-signé."""
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, ignore_errors=True)
    for n, s in (("c.cnf", CONF), ("index.txt", ""), ("serial", "01\n")):
        with open(os.path.join(d, n), "w", newline="\n") as f:
            f.write(s)
    run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "r.pem", "-config", "c.cnf")
    dates = ("20200101000000Z", "20210101000000Z") if which == EXPIRED else ("20200101000000Z", "20490101000000Z")
    run("ca", "-batch", "-selfsign", "-config", "c.cnf", "-keyfile", "k.pem", "-in", "r.pem", "-out", "c.pem", "-notext", "-startdate", dates[0], "-enddate", dates[1])
    out = os.path.join(d, "all.pem")
    Path(out).write_text("".join(Path(d, n).read_text() for n in ("k.pem", "c.pem")))
    return out
