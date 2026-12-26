<p align="center"><img src="app/static/icon.svg" width="96" alt=""></p>
<h1 align="center">NetStat Ubi</h1>
<p align="center">Votre réseau UniFi en direct : qui parle à qui, ce qui passe, ce qui est bloqué.<br><a href="README.en.md">English version</a></p>

![Vue d'ensemble](docs/images/overview.jpg)

NetStat Ubi interroge **directement** votre passerelle UniFi et reçoit son journal de pare-feu. Chaque connexion autorisée ou bloquée s'affiche en temps réel. AdGuard Home et Home Assistant peuvent compléter les données, mais aucun des deux n'est nécessaire.

## Ce qu'il montre

| Page | Contenu |
|---|---|
| Vue d'ensemble | Tableau de bord à composer soi-même : indicateurs, carte animée du trafic, accès Internet en direct, connexions, carte du monde, connexions entrantes, gros consommateurs, applications, bornes Wi-Fi, etc. Six modèles prêts à l'emploi |
| Direct | Tableau des connexions et des requêtes DNS, panneau de filtres (période, appareil, application, pays, port, etc.), recherche dans l'historique, export CSV |
| Consommation | Volume reçu et envoyé par appareil sur 1 h, 24 h ou 7 jours, applications, types de communication, pays |
| Appareils | Chaque appareil avec son icône et sa fiche : volumes, applications, destinations, pays, blocages, signal Wi-Fi, débit ; renommer, masquer, surveiller |
| Topologie | Plan du réseau dessiné tout seul : accès, passerelle, switchs, bornes, appareils, avec débit, port, vitesse et PoE ; tout se déplace, se renomme, se regroupe ou se masque |
| DHCP | Plages, baux, adresses libres et conflits ; réserver, modifier ou libérer une adresse, renommer ou bloquer un appareil |
| Ports | Ouvertures de la passerelle et leur trafic réel ; ouvrir, suspendre ou fermer, avec source et durée limitées |
| Réseau | Accès ISP 1 et ISP 2, débit et latence sur 7 jours, bornes, switchs |
| Surveillance | Sondes ping, TCP, page web, DNS et certificat : barres de disponibilité, temps de réponse, incidents, maintenance ; états d'Uptime Kuma |
| Services | Machines, stockages et sauvegardes Proxmox ; domaines, destinations et certificats de NPM ou NPMplus |
| Alertes | Coupure Internet, latence, nouvel appareil, rafale de blocages, service injoignable, certificat à renouveler, etc. |
| Réglages | Tout se règle dans la page, sans fichier à modifier |

- Français et anglais, six thèmes (quatre sombres, deux clairs), écran de téléphone compris.
- Autant de tableaux de bord que voulu, ouverts par un lien `/v/nom`, avec un mode pour écran mural.
- Pays des adresses et carte du monde, à partir d'un fichier local facultatif.
- Actions UniFi facultatives et éteintes au départ : clé d'écriture à part, code demandé, aperçu avant chaque changement, vérification sur la passerelle, annulation. Voir [la configuration](docs/CONFIGURATION.md#actions-unifi).
- Switchs de toute marque lus par SNMP v2c ou v3, en lecture seule, s'ils respectent les tables standard.
- Modules facultatifs, éteints au départ et en lecture seule : Uptime Kuma, Proxmox, Nginx Proxy Manager et NPMplus. Leurs informations apparaissent aussi dans la fiche des appareils concernés.
- Module Paquets, éteint au départ : ouverture d'un fichier Wireshark ou capture en direct, détail de chaque paquet, conversations et anomalies. Voir [la configuration](docs/CONFIGURATION.md#paquets).
- Alertes dans la page, et vers ntfy, Discord ou l'adresse de votre choix.
- Python seul, sans aucune bibliothèque à installer. Aucune donnée ne sort de chez vous, sauf les alertes que vous configurez.

![Consommation](docs/images/usage.jpg)

![Direct](docs/images/live.jpg)

<details><summary>Thème clair et téléphone</summary>

![Réseau, thème Givre](docs/images/network.jpg)

<img src="docs/images/mobile.jpg" width="300" alt="Vue d'ensemble sur téléphone, thème Néon">
</details>

## Essayer sans matériel

Avec Python 3.12, un réseau inventé tourne sur votre machine :

```
python -m demo
```

Puis ouvrez <http://localhost:8095>. `python -m demo --setup` montre l'assistant de premier démarrage.

## Installer

Il faut Docker avec Compose, sur une machine allumée en permanence, et une passerelle UniFi avec UniFi Network.

```
git clone https://github.com/Gaerisson/netstat-ubi.git
cd netstat-ubi
docker compose up -d --build
```

Ouvrez `http://ADRESSE-DE-LA-MACHINE:8095`. L'assistant demande :

1. **Qui peut ouvrir la page** : libre sur votre réseau (par défaut) ou avec mot de passe.
2. **Votre passerelle** : son adresse et une clé créée dans UniFi Network, Integrations, Create New API Key. La clé a les droits du compte qui la crée : utilisez un compte en lecture seule.
3. **Le journal du pare-feu** : il donne les connexions en direct. Les réglages UniFi à faire sont détaillés ci-dessous.
4. **Les options** : thème, AdGuard Home.

Faites l'assistant dès le démarrage : tant qu'il n'est pas terminé, la première personne qui ouvre la page choisit l'accès.

### Régler le journal dans UniFi

1. Settings, CyberSecure, Traffic Logging. Pour Activity Logging, choisissez **SIEM Server**.
2. Indiquez l'adresse de la machine Docker et le port **5514**.
3. Dans Contents, gardez Gateway, Security Detections et Firewall Default Policy.
4. Cochez **Syslog Logging** sur les règles de blocage que vous voulez voir.
5. Pour voir aussi les connexions autorisées : dans Policy Engine, créez une règle Internal vers External, Allow, état **New** seulement, avec Syslog Logging. Placez-la **après** vos règles de blocage : placée avant, elle laisserait passer ce qu'elles bloquent.

Les noms de menus peuvent changer d'une version d'UniFi Network à l'autre (vérifiés sur la 11.1).

### Rien n'arrive dans Direct ?

- Réglages, Journal indique si des messages arrivent. S'ils viennent d'une adresse inconnue, un bouton permet de l'accepter. Docker remplace parfois l'adresse de la passerelle par la sienne.
- Le port 5514 en **UDP** doit être ouvert sur la machine Docker.
- Une règle sans Syslog Logging ne produit aucune ligne.

## Mettre à jour, sauvegarder

```
git pull
docker compose up -d --build
```

Réglages et historique sont dans le volume `data` et sont conservés. Ce volume contient votre clé UniFi : traitez ses sauvegardes comme un mot de passe. `docker compose down -v` l'efface définitivement.

## Documentation

- [INSTALL-IA.md](INSTALL-IA.md) : à donner à une IA pour qu'elle installe NetStat Ubi sur une autre machine
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) : réglages, variables, pays, alertes, vues
- [docs/SECURITE.md](docs/SECURITE.md) : protections, limites, mot de passe oublié
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) : fonctionnement interne, tests, développement

Projet indépendant, sans lien avec Ubiquiti Inc. UniFi est une marque d'Ubiquiti.
