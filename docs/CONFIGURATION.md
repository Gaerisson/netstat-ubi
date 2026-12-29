# Configuration

Tout se règle dans la page, menu Réglages. Les changements s'appliquent sans redémarrer.

## Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `TZ` | `Europe/Paris` dans compose | Fuseau horaire |
| `WEB_PORT` | 8095 | Port de la page |
| `SYSLOG_PORT` | 5514 | Port UDP du journal |
| `DATA_DIR` | `/data` | Dossier des réglages et de l'historique (hors compose) |

Dans `compose.yml`, `WEB_PORT` et `SYSLOG_PORT` changent les ports de la machine ; ceux du conteneur ne bougent pas.

Aucune autre variable n'est lue : adresses, clés et mots de passe se saisissent dans la page (assistant au premier démarrage, puis Réglages) et restent dans `config.json`, dans le volume.

## Rafraîchissement et historique

| Réglage | Plage | Défaut |
|---|---|---|
| Page | 1 à 60 s | 1 s |
| Accès Internet (débit, ping, état) | 1 à 30 s | 2 s |
| UniFi (le reste) | 5 à 300 s | 10 s |
| AdGuard Home | 2 à 60 s | 3 s |
| Durée de l'historique | 1 à 720 h | 24 h |
| Place maximale | 50 à 20 480 Mo | 1 024 Mo |

Les connexions du pare-feu arrivent d'elles-mêmes : seul le rythme d'affichage les concerne.

## Deux accès Internet

Un second accès apparaît tout seul si la passerelle en a un. Réglages, Internet permet de les renommer et d'indiquer leur débit maximal, qui sert aux jauges.

## Appareils

Chaque fiche permet de renommer l'appareil, de le **masquer** (il disparaît des tableaux et classements, mais ses connexions restent enregistrées) ou d'indiquer qu'il doit **rester en local** : une alerte part s'il atteint Internet. NetStat Ubi observe seulement ; pour bloquer, créez une règle dans UniFi.

## Consommation

Les volumes viennent des compteurs de la passerelle. Ils sont comptés à partir de l'installation de la version 1.2.0 : l'historique antérieur n'existe pas. Un arrêt de NetStat Ubi de plus de 15 minutes laisse un trou, sans estimation.

Les applications sont reconnues d'après les noms de domaine demandés. Elles sont donc classées en **nombre de connexions et de requêtes**, pas en octets, sauf si la passerelle fournit elle-même le volume par application. Un appareil qui utilise un autre DNS, ou un DNS chiffré, peut ne montrer aucune application.

## Tableaux de bord

La vue d'ensemble est faite de widgets : indicateurs, carte en direct, Internet en direct, tableau des connexions, carte du monde, connexions entrantes, bornes Wi-Fi, etc. **Personnaliser** permet d'en ajouter, de les retirer, de les déplacer (souris ou flèches du clavier), de les redimensionner par le coin et de régler leur contenu. Rien n'est gardé avant Enregistrer ; Disposition d'origine revient au départ.

La disposition est commune à tous les appareils. Sur un écran étroit, les widgets se rangent les uns sous les autres.

**Modèles** remplace la disposition par un ensemble prêt à l'emploi : vue générale, consommation, sécurité, Wi-Fi, accès Internet. La disposition précédente reste proposée dans la même fenêtre. Écran mural crée une vue à part.

## Vues par lien

Une vue est un tableau de bord à part, ouvert par `/v/nom`, avec ses widgets, son filtre et son thème. Créez-la dans Réglages, Vues enregistrées, ou depuis Direct pour partir d'un filtre. Elle se personnalise comme la vue d'ensemble. Le mode écran mural masque le menu.

La recherche accepte un nom, une adresse, une règle, un domaine, un port, ou `pays:FR` (`country:FR`).

## Topologie

Le plan se dessine tout seul à partir de la passerelle UniFi. Un trait plein est une liaison annoncée par un équipement ; un trait pointillé est une déduction. Par exemple, plusieurs appareils filaires sur un même port de la passerelle supposent un switch, ou un hôte de machines virtuelles, entre les deux.

**Modifier** permet de déplacer, renommer, changer l'icône, rattacher ailleurs, regrouper, masquer, et d'ajouter un équipement ou un lien. Une retouche l'emporte toujours sur la détection ; **Revenir à l'automatique** l'annule.

## Actions UniFi

Éteintes au départ : NetStat Ubi ne fait alors que lire. Pour les activer, Réglages, Actions UniFi :

1. Choisissez un code d'action, de 6 à 64 caractères.
2. Dans UniFi, créez un administrateur local réservé à NetStat Ubi, avec le droit de modifier Network, puis une clé d'API avec ce compte. Gardez la clé de lecture telle quelle.
3. Collez cette seconde clé, cochez Autoriser les actions et enregistrez.

La consultation reste libre. Le code débloque les actions pendant 10 minutes, sur l'appareil où il est saisi.

| Où | Actions |
|---|---|
| DHCP, fiche d'un appareil | Réserver, modifier ou libérer une adresse, renommer, bloquer, débloquer |
| Ports | Ouvrir, suspendre, reprendre ou fermer un port |
| Topologie, switch UniFi | Couper puis rétablir l'alimentation PoE d'un port |

Chaque action montre un aperçu avant et après. « Fait, et vérifié sur la passerelle » n'apparaît qu'après relecture. Le journal garde les 200 dernières actions et propose l'annulation quand elle est possible.

Une ouverture peut être limitée à une source et à une durée. La fermeture automatique demande que NetStat Ubi fonctionne à l'échéance ; sinon, elle a lieu à son redémarrage.

Le redémarrage PoE utilise l'API officielle quand elle répond. Les autres actions passent par l'API interne d'UniFi, qui peut changer lors d'une mise à jour : une réponse inattendue bloque l'action. Si une box en mode routeur précède la passerelle, un port doit aussi être ouvert sur la box.

Code oublié : le bouton du même nom efface le code et la clé d'écriture. Il est refusé tant qu'une fermeture automatique est prévue.

## Commutateurs

Réglages, Commutateurs. NetStat Ubi lit les ports, les débits, la position des appareils et les voisins des switchs qui suivent les tables standard, quelle que soit la marque. Il n'écrit jamais sur un switch.

1. Dans l'administration du switch, activez SNMP en lecture seule, et LLDP si possible.
2. Dans la page, ajoutez le switch : adresse, version, compte ou communauté.
3. **Tester et enregistrer** indique ce que ce modèle fournit réellement.

- SNMPv3 fonctionne avec authentification, **sans chiffrement**. Un switch qui impose le chiffrement ne peut pas être lu.
- Une donnée absente du switch s'affiche « non fournie ».
- **Chercher sur le réseau** est facultatif : un essai par adresse, 40 par seconde au plus, sur un réseau privé de 1024 adresses au plus, sans essayer aucun mot de passe. Un switch qui ne répond pas à cette recherche peut être ajouté à la main.

## Surveillance

La surveillance est intégrée et ne demande aucun autre logiciel. Une sonde s'ajoute depuis la page Surveillance ou depuis la fiche d'un appareil, 100 au plus.

| Sonde | Ce qu'elle vérifie |
|---|---|
| Ping | L'adresse répond |
| Port TCP | Le port accepte la connexion |
| Page web | La page répond sans erreur et, si vous le voulez, contient un texte donné |
| DNS | Le nom est résolu |
| Certificat | Jours restants avant expiration |

Une panne est déclarée après plusieurs échecs de suite, pas au premier ; le nombre d'essais, l'intervalle (20 s à 1 h) et le délai se règlent par sonde. La mise en maintenance suspend les mesures sans créer d'incident.

- Si le système interdit le ping, la sonde l'indique au lieu d'annoncer une panne : choisissez alors Port TCP.
- Les certificats auto-signés sont acceptés : la sonde mesure la disponibilité et l'expiration, pas la confiance.

## Modules

Tous sont facultatifs, éteints au départ et en lecture seule. Ils se règlent dans Réglages, avec un bouton d'essai. Un module éteint n'affiche rien.

| Module | À fournir | Ce qui s'affiche |
|---|---|---|
| Uptime Kuma | Adresse, clé API (version 1.21 ou plus récente) | État et temps de réponse des sondes, dans Surveillance |
| Proxmox | Adresse, jeton d'API avec le rôle PVEAuditor sur `/` | Nœuds, machines, conteneurs, stockages, sauvegardes, dans Services |
| Nginx Proxy Manager, NPMplus | Adresse de l'administration, compte dédié | Domaines, destination, certificat, dans Services |

- **Uptime Kuma** : dès la création d'une première clé, Uptime Kuma n'accepte plus l'identifiant et le mot de passe sur sa page `/metrics`. Vérifiez qu'aucun autre outil ne s'en sert. NetStat Ubi ne crée pas de sondes dans Uptime Kuma, qui n'a pas d'API officielle pour cela.
- **NPM** : créez un utilisateur avec le droit Voir seulement sur les hôtes proxy et les certificats, la visibilité sur tous les éléments, et sans double authentification. NPM et NPMplus sont reconnus automatiquement. NPM annonce la fin des certificats à son heure locale, sans durée : NetStat Ubi lit donc aussi le certificat servi sur le port 443 de la même adresse. Si ce port n'est pas joignable, la date annoncée est gardée et le seuil réglé s'applique tel quel.
- **HTTPS** : l'empreinte du certificat est retenue à la première connexion, comme pour la passerelle.

**Discord** : les alertes peuvent être envoyées dans un salon par un webhook (Réglages, Alertes), et le trafic Discord est reconnu dans Consommation. Le contenu des messages est chiffré et n'est pas visible.

## Paquets

Ce module montre le détail de chaque paquet, à partir d'un fichier ou d'une capture en direct. Il est éteint au départ : allumez-le dans Réglages. Il demande le code d'action, même si les actions UniFi sont éteintes.

**Fichier** : bouton Ouvrir un fichier, ou glisser-déposer. Formats pcap et pcapng, ceux de Wireshark et de tcpdump.

**Direct** : bouton Capture en direct. Choisissez l'équipement, son adresse et l'interface, puis collez la commande obtenue dans un terminal de votre ordinateur. L'équipement écoute avec tcpdump, votre ordinateur transmet, la page affiche. NetStat Ubi ne se connecte pas à l'équipement et ne voit pas son mot de passe.

- Il faut un accès SSH à l'équipement et `tcpdump` dessus. Sous Windows avec Wireshark, la capture se fait sur l'ordinateur lui-même, sans SSH.
- Le nom de l'interface dépend du modèle. Sur l'équipement, `tcpdump -D` en donne la liste.
- La commande sert une seule fois, dans les deux minutes.
- Une machine ne voit que le trafic qui la traverse. Deux appareils sur le même switch se parlent sans passer par la passerelle.

**Filtre** : les mots s'additionnent, un `-` devant exclut.

| Exemple | Résultat |
|---|---|
| `ip:192.168.1.20 port:443` | Trafic HTTPS de cet appareil |
| `proto:dns -name:exemple.fr` | Requêtes DNS, sauf ce domaine |
| `app:discord` | Trafic reconnu comme Discord |
| `is:retrans`, `is:rst` | Retransmissions, connexions coupées |

**À regarder** signale les connexions refusées ou sans réponse, les retransmissions, les échanges non chiffrés et les erreurs DNS. Un mot de passe en clair y est signalé sans être affiché ; il reste visible dans le détail du paquet.

**Limites** : 100 Mo ou 300 000 paquets, une capture à la fois, dix minutes au plus en direct. Au-delà, la capture est coupée et la page l'indique. Elle est effacée par le bouton Effacer, au bout d'une heure, et à chaque démarrage. Le contenu chiffré n'est pas lisible. Pour aller plus loin, exportez le fichier et ouvrez-le dans Wireshark.

## Réception par API

Un autre outil (pare-feu, IDS, SIEM) peut envoyer ses connexions et ses alertes à NetStat Ubi. Dans Réglages, Réception par API, créez un jeton : il est affiché une seule fois, seule son empreinte est conservée. Il permet d'envoyer, jamais de lire. Sans jeton créé, l'entrée est fermée.

```
curl -X POST http://192.168.1.10:8095/api/events -H "Authorization: Bearer JETON" -d '{"src":"192.0.2.10","dst":"203.0.113.5","port":443,"proto":"tcp","action":"block"}'
```

- **Corps** : un objet JSON, une liste, `{"events": [...]}`, un objet par ligne, ou des lignes de journal UniFi ou CEF, y compris dans un champ `message`. 1 Mo au plus.
- **Obligatoire** : l'adresse source et l'adresse de destination. **Facultatif** : ports, protocole, action, règle, heure, sens.
- **Noms reconnus** : `src`, `src_ip`, `source.ip`, `id.orig_h` et leurs équivalents (Elastic ECS, Suricata, Zeek). Une alerte Suricata (`alert.signature`) rejoint les menaces.
- **Heure** : gardée si elle est à moins de 5 minutes de la réception, sinon remplacée par l'heure de réception.
- **Réponse** : `{"accepted": 1, "refused": 0, "lost": 0}`. 400 : rien de lisible. 401 : jeton refusé. 413 : envoi trop gros. 429 : trop d'événements d'un coup, `lost` dit combien sont perdus.

Le jeton circule en clair sur le réseau local, comme le reste de la page en HTTP.

## Alertes

| Alerte | Seuil par défaut |
|---|---|
| Connexion Internet coupée | après 15 s |
| Passage sur l'autre accès | immédiat |
| Latence élevée | 100 ms pendant 60 s |
| Processeur de la passerelle | 90 % pendant 60 s |
| Température de la passerelle | 85 °C pendant 60 s |
| Équipement hors ligne | après 60 s |
| Nouvel appareil | immédiat |
| Appareil local qui atteint Internet | immédiat |
| Rafale de blocages | 600 en une minute |
| Journal muet | 15 min |
| Source injoignable | après 2 min |
| Disque plein | immédiat |
| Service injoignable (sonde) | selon les essais de la sonde |
| Certificat à renouveler | 14 jours avant, ou dans le dernier quart de sa durée si elle est plus courte |

Chacune se désactive ou se règle dans Réglages, Alertes. Envoi possible vers ntfy, Discord ou une adresse au choix, avec un bouton d'essai. L'adresse au choix reçoit :

```json
{"app": "netstat-ubi", "kind": "wan_down", "severity": "bad", "resolved": false, "text": "…", "data": {"name": "ISP 1"}}
```

Avec ntfy.sh ou Discord, le nom des appareils concernés passe par ces services.

## Home Assistant (MQTT)

Réglages, Home Assistant (MQTT). Module éteint au départ, en lecture seule : NetStat Ubi publie, Home Assistant ne commande rien.

1. Dans Home Assistant, il faut un courtier (le module complémentaire Mosquitto convient) et l'intégration MQTT.
2. Créez un compte réservé à NetStat Ubi, sans droit d'administration.
3. Saisissez l'adresse, le port et ce compte, puis testez. L'essai se connecte sans rien publier.

L'appareil « NetStat Ubi » apparaît seul, sans YAML :

| Type | Entités |
|---|---|
| Capteurs | note de sécurité, problèmes ouverts, menaces, appareils connectés, débits, latence, liaison Internet active, requêtes DNS sur 24 h et part bloquée, dernière alerte, version |
| Capteurs binaires | Internet, alerte grave en cours, logiciel malveillant suspecté, journal du pare-feu reçu |
| Événements | nouvel appareil (`new`), menace (type de menace), coupure Internet (`down`, `up`) |
| Présence | un suivi par appareil choisi dans sa fiche ; absent après 3 minutes, inconnu si la passerelle ne répond plus |

Exemple d'automatisation :

```yaml
triggers:
  - trigger: state
    entity_id: event.netstat_ubi_new_device
    not_from: unavailable
actions:
  - action: notify.notify
    data:
      message: "{{ trigger.to_state.attributes.text }}"
```

- Une règle d'alerte éteinte, ou un appareil mis en silence, n'envoie pas d'événement.
- Les noms et les textes suivent la langue des alertes.
- L'état et la présence sont gardés par le courtier : tout compte autorisé à les lire peut les voir.
- « Ne plus utiliser » retire les entités de Home Assistant.
- Sans chiffrement (TLS), le mot de passe circule en clair sur votre réseau. Avec, le certificat est mémorisé au premier contact.
- Si l'adresse change ou si le chiffrement est retiré, le compte est à saisir de nouveau.

## Pays

La recherche de pays se fait sur votre serveur : aucune adresse n'est envoyée. Elle lit « IP to Country Lite » de [db-ip.com](https://db-ip.com/db/download/ip-to-country-lite) (licence CC BY 4.0, environ 4 Mo). Le fichier n'est jamais téléchargé sans votre accord.

- **Dans la page** : Réglages, Rythme et historique, Pays des adresses. Le bouton le télécharge et l'applique sans redémarrage.
- **À la main**, si le serveur n'a pas accès à Internet : renommez le CSV `dbip-country-lite.csv.gz`, puis

```
docker cp dbip-country-lite.csv.gz netstat-ubi:/data/
docker compose restart
```

Sans ce fichier, tout fonctionne sauf les pays et la carte du monde.

## Mise à jour automatique avec Portainer

À chaque nouvelle version envoyée sur `main`, GitHub lance les tests, publie l'image privée `ghcr.io/gaerisson/netstat-ubi`, puis avance la branche `stable`. Une stack Portainer de type « Repository » suit cette branche :

- fichier `portainer.yml`, référence `refs/heads/stable`, « GitOps updates » par interrogation (5 min) ;
- un accès au dépôt et au registre `ghcr.io` enregistré dans Portainer ;
- aucune variable à remplir : l'assistant s'ouvre au premier démarrage ;
- les données vivent dans le volume `netstat-ubi_data`. En supprimant la stack, ne cochez pas la suppression des volumes si vous voulez les garder.

Pour publier une version : changer le numéro dans `app/__init__.py`, `compose.yml` et `portainer.yml` (un test vérifie qu'ils concordent). Un numéro déjà publié n'est jamais remplacé. Pour revenir en arrière : remettre l'ancien numéro d'image dans `portainer.yml`, sur la branche `stable`.
