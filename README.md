<p align="center"><img src="app/static/icon.svg" width="96" alt=""></p>
<h1 align="center">NetStat Ubi</h1>
<p align="center">Votre réseau UniFi en direct : qui parle à qui, ce qui passe, ce qui est bloqué.<br><a href="README.en.md">English version</a></p>

![Vue d'ensemble](docs/images/overview.jpg)

NetStat Ubi interroge **directement** votre passerelle UniFi et reçoit son journal de pare-feu. Chaque connexion autorisée ou bloquée s'affiche en temps réel. AdGuard Home et Home Assistant peuvent compléter les données, mais aucun des deux n'est nécessaire.

## Ce qu'il montre

| Page | Contenu |
|---|---|
| Vue d'ensemble | Tableau de bord à composer soi-même : indicateurs, carte animée du trafic, accès Internet en direct, connexions, carte du monde, connexions entrantes, gros consommateurs, applications, bornes Wi-Fi, etc. Six modèles prêts à l'emploi |
| Direct | Tableau des connexions et des requêtes DNS avec un niveau de risque expliqué, filtres cumulables par colonne, colonnes à choisir, déplacer et élargir, recherche dans l'historique, export CSV |
| Carte | Trois visuels au choix, dont la carte du monde en direct ; couleurs entrant, DNS et sortant, taille selon le volume, trait selon la vitesse du lien ; un clic sur un pays montre les appareils, applications, destinations et ports, autorisés ou bloqués |
| Sécurité, onglet Menaces | Constats classés par gravité et expliqués (balayage de ports, machines internes sondées, essais répétés, alertes de la passerelle), avec la règle proposée ; à marquer comme vus ou normaux |
| Sécurité, onglet Liste noire | Adresses et réseaux bloqués dans les deux sens par la passerelle UniFi, ajoutés à la main ou pris dans des listes connues (Feodo Tracker, Spamhaus DROP, URLhaus, ThreatFox) renvoyées toutes les 12 heures ; aperçu, confirmation et annulation comme les autres actions |
| Consommation | Volume reçu et envoyé par appareil sur 1 h, 24 h ou 7 jours, applications, destinations les plus contactées, types de communication, pays |
| Appareils | Chaque appareil avec son icône et sa fiche : volumes, applications, destinations, pays, blocages, signal Wi-Fi, débit ; image du modèle, note (locale ou écrite dans UniFi), renommer, masquer, surveiller |
| Wi-Fi | Audit des bornes en phrases claires avec un conseil par constat (canaux partagés, occupation, puissance, câble lent, appareils mal captés), fiche et courbes par borne et par bande |
| Topologie | Plan du réseau dessiné tout seul : accès, passerelle, switchs, bornes, appareils, avec débit, port, vitesse et PoE ; tout se déplace, se renomme, se regroupe ou se masque. Vue simple ou avancée (réseau virtuel, signal), export en SVG, PNG ou JSON |
| DHCP | Plages, baux, adresses libres et conflits ; réserver, modifier ou libérer une adresse, renommer ou bloquer un appareil. Plan d'adressage : plages nommées, types d'appareils attendus, validation en un clic |
| Ports | Ouvertures de la passerelle et leur trafic réel ; ouvrir (un ou plusieurs ports, protocole proposé pour les ports connus), suspendre ou fermer, avec source et durée limitées ; ports ouverts de vos appareils, avec leur usage et un lien vers leur page web |
| Réseau | Accès ISP 1 et ISP 2, débit et latence sur 7 jours, bornes, switchs |
| PC et serveurs | Une carte par machine : processeur, mémoire, disques, réseau, température, services arrêtés et dernière heure en courbes ; ce qui mérite un regard passe en premier. Windows, Linux, Proxmox et Portainer réunis |
| Surveillance | Sondes ping, TCP, page web, DNS et certificat : barres de disponibilité, temps de réponse, incidents, maintenance ; états d'Uptime Kuma, avec ses groupes et son historique si vous indiquez sa page de statut publique ; pannes officielles des services vus sur votre réseau |
| Outils | Ping (un nombre d'essais ou en continu, une heure au plus), itinéraire, DNS, ports ouverts, réveil par le réseau, débit depuis le navigateur ou vers un serveur iperf3, et commandes à copier pour simuler perte et latence sur sa propre machine. L'outil lancé reste visible dans un encart quand on change de page |
| Barre du haut | Recherche d'une page, d'un appareil ou d'une adresse (Ctrl+K), débit en cours, alertes non vues, état de la liaison |
| Sécurité | Une note, les points à corriger du plus grave au simple conseil avec un lien vers la correction, et l'explication des entrées depuis Internet : acceptées, bloquées, pays. Aucun mot de passe n'est essayé |
| Services | Machines, stockages et sauvegardes de un ou plusieurs serveurs Proxmox ; domaines, destinations et certificats de NPM ou NPMplus |
| Alertes | Coupure Internet, latence, nouvel appareil, rafale de blocages, service injoignable, certificat à renouveler, etc. En plein écran sur les vues d'affichage, selon la gravité, le type et la durée choisis |
| Logs | Journal de l'outil (sources perdues ou revenues, connexions, réglages changés, ordres, alertes), lignes brutes de la passerelle, journaux des conteneurs et décomposition du temps de réponse DNS ; recherche, filtres, export en texte |
| Réglages | Tout se règle dans la page, sans fichier à modifier |

- Français et anglais, six thèmes (quatre sombres, deux clairs), écran de téléphone compris. Chaque thème a sa forme de courbes (lissée, droite, escalier, barres), modifiable dans les réglages.
- Réception par API : un autre outil (pare-feu, IDS, SIEM) envoie ses connexions et ses alertes avec un jeton. Éteinte tant qu'aucun jeton n'est créé. Voir [la configuration](docs/CONFIGURATION.md#réception-par-api).
- Tableaux triables d'un clic sur l'en-tête, DHCP compris. Une adresse refusée par la passerelle dit pourquoi, et qui l'occupe déjà.
- QR code pour rejoindre le Wi-Fi, fabriqué dans la page. Un appareil à l'emplacement inconnu se place soi-même sur le plan.
- Les noms de sites des tableaux s'ouvrent d'un clic ; un site bloqué demande d'abord confirmation.
- Autant de tableaux de bord que voulu, ouverts par un lien `/v/nom`, avec un mode pour écran mural.
- Pays des adresses et carte du monde, à partir d'un fichier local facultatif.
- Actions UniFi facultatives et éteintes au départ : clé d'écriture à part, code demandé, aperçu avant chaque changement, vérification sur la passerelle, annulation. Voir [la configuration](docs/CONFIGURATION.md#actions-unifi).
- Bloquer ou autoriser une adresse, un pays ou un port depuis une ligne du tableau (clic droit ou détail), et faire sortir un appareil par un VPN, avec coupure si le tunnel tombe.
- Switchs de toute marque lus par SNMP v2c ou v3, en lecture seule, s'ils respectent les tables standard. La marque est reconnue, l'ajout est guidé et l'essai immédiat.
- Switchs sans SNMP lus par leur page web : Netgear Plus (GS105E, GS108E, GS308E…) et TP-Link Easy Smart. État, vitesse et compteurs des ports, en lecture seule. Cette page n'est pas chiffrée : utilisez un mot de passe réservé au switch. TP-Link ne donne que des paquets, pas de débit. Formats vérifiés sur des pages publiées, pas sur un vrai switch. Le format Netgear vient de py-netgear-plus (Apache 2.0).
- Modules facultatifs, éteints au départ : Uptime Kuma, Proxmox, Nginx Proxy Manager et NPMplus (domaines, flux, certificats, listes d'accès, service et machine derrière chaque domaine), pannes des services en ligne. Leurs informations apparaissent aussi dans la fiche des appareils concernés.
- PC et serveurs, facultatif : système, processeur, mémoire, disques, réseau et services, dans la page PC et serveurs et la fiche de l'appareil, lus sur windows_exporter (Windows) ou node_exporter (Linux). Proxmox et Portainer remplissent déjà ce panneau pour les machines qu'ils connaissent.
- Portainer (conteneurs, état, ports publiés, mises à jour d'images, journaux) et FRP (tunnels, trafic) : facultatifs. Sur votre clic et avec le code des actions, NetStat Ubi peut démarrer, arrêter ou redémarrer un conteneur, et suspendre ou réactiver un domaine de Nginx Proxy Manager. Chaque ordre laisse une trace.
- La page Services se personnalise : masquer, renommer, changer l'icône, ordonner et replier. Le réveil par le réseau envoie une diffusion qui peut ne pas sortir d'un conteneur Docker en réseau pont : NetStat Ubi le vérifie par un ping et le dit.
- Module Paquets, éteint au départ : ouverture d'un fichier Wireshark ou capture en direct, détail de chaque paquet, conversations et anomalies. Voir [la configuration](docs/CONFIGURATION.md#paquets).
- Alertes dans la page, et vers Telegram, ntfy, Discord ou l'adresse de votre choix : gravité minimale, heures calmes et résumé de la semaine.
- Home Assistant par MQTT, éteint au départ : un appareil « NetStat Ubi » et ses entités apparaissent seuls, avec des événements pour vos automatisations et la présence des appareils que vous choisissez. Lecture seule. Voir [la configuration](docs/CONFIGURATION.md#home-assistant-mqtt).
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

Ouvrez `http://ADRESSE-DE-LA-MACHINE:8095`. Choisissez d'abord qui peut ouvrir la page : libre sur votre réseau (par défaut) ou avec mot de passe. L'assistant a ensuite trois étapes :

1. **Votre passerelle** : son adresse est cherchée pour vous (.1 et .254 du réseau) ; il reste à coller une clé créée dans UniFi Network, Integrations, Create New API Key. La clé a les droits du compte qui la crée : utilisez un compte en lecture seule.
2. **Le journal du pare-feu** : il donne les connexions en direct. Les réglages UniFi à faire sont détaillés ci-dessous.
3. **Les compléments** : un bouton cherche AdGuard Home, Proxmox, Nginx Proxy Manager, Portainer, Uptime Kuma et Home Assistant sur un réseau privé, sans essayer aucun identifiant. Facultatif, comme le choix du thème. La même recherche se relance à tout moment depuis Réglages, Chercher des compléments.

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
