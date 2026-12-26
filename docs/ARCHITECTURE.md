# Architecture

Un seul processus Python 3.12, bibliothèque standard uniquement. La page est en HTML, CSS et modules JavaScript, sans étape de construction.

```
passerelle UniFi --- syslog UDP 5514 ---> sources.Syslog -> parse --+
                 <-- HTTPS, X-API-KEY --- unifi (état, appareils)   |
AdGuard Home     <-- facultatif --------- sources.AdGuard ----------+--> store (mémoire + SQLite)
Home Assistant   <-- facultatif --------- sources.HomeAssistant     |          |
                                                                    alerts     v
                                       navigateur <--- SSE, JSON ------------ server
```

| Fichier | Rôle |
|---|---|
| `app/parse.py` | Une ligne syslog UniFi devient un événement : sens, décision, règle, accès utilisé |
| `app/store.py` | 15 minutes en mémoire pour le direct, historique SQLite, mesures, alertes |
| `app/net.py` | Client HTTP : connexion gardée, pas de redirection, certificat contrôlé avant l'envoi d'un secret |
| `app/unifi.py` | Lecture de `/proxy/network/api/s/<site>/stat/{device,sta,health}` |
| `app/actions.py` | Actions UniFi : verrou, clé d'écriture, aperçu, exécution, relecture, journal, fermeture automatique |
| `app/usage.py` | Volumes par appareil, calculés par différence entre deux relevés des compteurs UniFi |
| `app/apps.py`, `app/kinds.py` | Application et type de communication d'après le domaine et le port ; type d'appareil |
| `app/sources.py` | Syslog, AdGuard Home, Home Assistant, pays |
| `app/topology.py` | Plan du réseau : UniFi, puis SNMP, puis déductions ; les retouches manuelles priment |
| `app/modules/snmp.py` | Lecture SNMP v2c et v3 (IF-MIB, LLDP-MIB, BRIDGE-MIB, Q-BRIDGE-MIB) |
| `app/modules/scan.py` | Recherche de switchs sur un réseau privé, lancée à la main |
| `app/modules/monitor.py` | Sondes ping, TCP, HTTP, DNS et certificat, incidents, disponibilité |
| `app/modules/kuma.py`, `proxmox.py`, `npm.py` | Lecture d'Uptime Kuma (`/metrics`), de Proxmox (`/api2/json`), de NPM et NPMplus (`/api`) |
| `app/alerts.py` | Règles, délais, messages FR/EN, envois |
| `app/config.py` | Validation et enregistrement des réglages |
| `app/server.py` | Page, API, flux en direct, accès |
| `app/static/` | Interface ; `themes.css` contient les couleurs, `js/pages/` une page par fichier |
| `demo/` | Réseau inventé, pour essayer sans matériel |

## Choix

- **Syslog pour le direct, API pour l'état.** L'API locale ne fournit pas les connexions refusées une par une ; le journal, si.
- **Les événements identiques sont groupés** avec un compteur : une rafale ne sature ni la page ni le disque.
- **Une seule préparation par seconde**, partagée entre tous les navigateurs ouverts.
- **Fichiers de la page lus au démarrage** : redémarrez le serveur après une modification.
- **CSP stricte** : ni script ni style en ligne. Le contenu venu du réseau est toujours inséré comme texte.

L'API UniFi utilisée est celle de l'application locale ; Ubiquiti peut la modifier. Les champs absents sont simplement masqués.

## API

Toutes les adresses demandent une session si un mot de passe est réglé, sauf `/healthz` et `/api/boot`. Les écritures demandent l'en-tête `X-NetStat: 1`.

| Adresse | Contenu |
|---|---|
| `GET /api/stream?every=N` | Flux en direct (SSE) |
| `GET /api/search` | Historique : `q`, `b` (0/1), `s` (in, out, lan, dns, fw), `dev`, `wan`, `app`, `type`, `cc`, `pr`, `port`, `since` (secondes), `hidden=1`, `limit` |
| `GET /api/usage?s=` | Volumes par appareil, applications, types et pays sur la période |
| `GET /api/export.csv` | Même recherche, 20 000 lignes au plus |
| `GET /api/series`, `/api/device?ip=`, `/api/alerts` | Courbes, fiche d'un appareil, alertes |
| `GET` ou `POST /api/settings` | Réglages, secrets masqués |
| `POST /api/test`, `/api/trust` | Essai d'une source, acceptation d'un certificat |
| `GET` ou `POST /api/scan` | État de la recherche de switchs, lancement ou arrêt |
| `GET /api/modules` | État et données des modules allumés |
| `GET /api/monitors`, `/api/monitor?id=&h=` | Sondes, mesures et incidents d'une sonde |
| `GET /api/control` | DHCP, ouvertures de port, état du verrou, journal des actions |
| `POST /api/act/{unlock,code,lock,forget,plan,do,undo}` | Verrou, aperçu, exécution et annulation d'une action |
| `GET /healthz` | État du service |

## Développer

```
python -m unittest discover -s tests -t .
python -m demo
```

Une couleur s'ajoute dans chaque thème de `themes.css`. Un texte s'écrit `L("français", "English")`.
