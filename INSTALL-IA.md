# Installer NetStat Ubi : guide pour une IA

Vous êtes un assistant (Claude Code, Codex ou autre) et l'utilisateur vous demande d'installer NetStat Ubi. Suivez ces étapes dans l'ordre. Chaque étape a un contrôle : ne passez à la suivante que s'il réussit.

## Règles

1. **Ne demandez jamais dans la discussion** le mot de passe, la clé UniFi ni aucun jeton. L'utilisateur les saisit lui-même dans la page. Ne les lisez pas non plus dans le volume `data`.
2. **Ne modifiez rien dans UniFi, AdGuard, Home Assistant ou un pare-feu** sans accord explicite. Décrivez le changement, puis attendez.
3. Ne touchez pas aux autres conteneurs. Ne lancez jamais `docker compose down -v` : l'option `-v` efface l'historique et les réglages.
4. N'exposez pas la page sur Internet.
5. N'annoncez que ce que vous avez contrôlé.

## Étape 1 : vérifier la machine

Elle doit rester allumée et être joignable par la passerelle UniFi.

```
docker version
docker compose version
git --version
```

Contrôle : les trois commandes répondent, et `docker version` affiche une partie « Server ». Sinon, demandez l'accord de l'utilisateur avant d'installer quoi que ce soit.

Vérifiez que les ports 8095/tcp et 5514/udp sont libres :

- Linux : `ss -lntu | grep -E ':(8095|5514)\b'`
- Windows PowerShell : `Get-NetTCPConnection -LocalPort 8095 -ErrorAction SilentlyContinue; Get-NetUDPEndpoint -LocalPort 5514 -ErrorAction SilentlyContinue`

Contrôle : aucune ligne. Si un port est pris, choisissez-en un autre à l'étape 3, sans arrêter le programme en place.

## Étape 2 : récupérer le code

Le dépôt est privé : le compte GitHub de la machine doit y avoir accès. Si ce n'est pas le cas, l'utilisateur se connecte lui-même avec `gh auth login`.

```
git clone https://github.com/Gaerisson/netstat-ubi.git
cd netstat-ubi
```

Contrôle : `compose.yml` et `Dockerfile` sont présents.

## Étape 3 : démarrer

Seulement si un port ou le fuseau horaire doit changer, copiez `.env.example` en `.env` et modifiez-le. N'y mettez aucun secret.

```
docker compose up -d --build --wait
docker compose ps
```

Contrôle : l'état est `healthy`, et `http://localhost:8095/healthz` répond avec le code 200. En cas d'échec : `docker compose logs --tail 50`.

**Avec Portainer** : `compose.yml` construit l'image depuis les sources. Construisez-la d'abord sur la machine Docker (`docker build -t netstat-ubi:1.32.0 .`), puis créez une pile avec `compose.yml` sans la ligne `build: .` et avec `pull_policy: never`.

**Sans Docker** : Python 3.12 suffit. Indiquez un dossier de données durable, puis lancez `python -m app.server` avec la variable `DATA_DIR`. Le démarrage automatique reste à configurer selon le système.

## Étape 4 : l'utilisateur fait l'assistant

Donnez-lui l'adresse `http://ADRESSE-DE-LA-MACHINE:8095` et faites-le **tout de suite** : tant que l'assistant n'est pas terminé, la première personne qui ouvre la page choisit l'accès.

Il aura besoin :

- de décider si la page reste libre sur son réseau (par défaut) ou demande un mot de passe d'au moins 10 caractères ;
- de l'adresse de sa passerelle, par exemple `https://192.168.1.1` (l'assistant la cherche lui-même sur .1 et .254) ;
- d'une clé créée dans UniFi Network, Integrations, Create New API Key. Elle n'est affichée qu'une fois et a les droits du compte qui la crée : conseillez un compte en lecture seule.

Contrôle : l'utilisateur confirme que la page indique « UniFi est relié ».

| Message | Cause probable |
|---|---|
| Clé refusée | Clé mal copiée, supprimée, ou créée sur un autre équipement |
| Injoignable | Mauvaise adresse, ou machine Docker sur un réseau qui n'atteint pas la passerelle |
| Certificat différent | Certificat de la passerelle renouvelé : faites confirmer par l'utilisateur avant de l'accepter |

## Étape 5 : le journal du pare-feu

C'est ce qui affiche les connexions en direct. **Ce sont des changements dans UniFi : demandez l'accord avant chacun**, et proposez d'abord une sauvegarde de la configuration UniFi.

1. Settings, CyberSecure, Traffic Logging : Activity Logging sur **SIEM Server**, avec l'adresse de la machine Docker et le port 5514. Contents : Gateway, Security Detections, Firewall Default Policy. Si un serveur est déjà indiqué, arrêtez-vous et demandez : vous le remplaceriez.
2. **Syslog Logging** coché sur les règles de blocage voulues.
3. Facultatif, pour les connexions autorisées : dans Policy Engine, règle Internal vers External, Allow, état New seulement, Syslog Logging coché. **Placez-la après toutes les règles de blocage.** Placée avant, elle annulerait ces blocages.

Contrôle : Réglages, Journal affiche « Les connexions du pare-feu arrivent », et la page Direct défile.

Si rien n'arrive :

- la page signale une adresse inconnue : Docker remplace parfois l'adresse de la passerelle par la sienne. Montrez cette adresse à l'utilisateur ; s'il est d'accord, il l'accepte avec le bouton ;
- aucun message : vérifiez que le pare-feu de la machine laisse entrer 5514/**udp** depuis la passerelle. Demandez avant de l'ouvrir ;
- des messages sans connexion : aucune règle n'a Syslog Logging.

## Étape 6 : options

Les actions UniFi (réserver une adresse, ouvrir un port, bloquer un appareil) sont éteintes. Ne les activez que si la personne le demande : elle crée elle-même la clé d'écriture et choisit le code.

À proposer, sans insister : AdGuard Home (requêtes DNS), second accès Internet, appareils qui doivent rester en local, alertes, fichier des pays, sondes de surveillance, modules Uptime Kuma, Proxmox, NPM, PC et serveurs. La personne crée elle-même les clés et comptes en lecture seule, et les saisit dans la page. Voir [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Étape 7 : compte rendu

Indiquez à l'utilisateur : l'adresse de la page, ce qui est relié, ce qui a été changé dans UniFi et comment revenir en arrière, ce que vous n'avez pas pu contrôler.

## Mettre à jour, désinstaller

```
git pull
docker compose up -d --build --wait
```

`docker compose down` arrête et retire le conteneur en gardant les données. Pour les effacer aussi, faites confirmer : c'est définitif. Pensez ensuite à supprimer la clé dans UniFi et à remettre le journal comme avant.

## Modifier le code

Lisez [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Tests : `python -m unittest discover -s tests -t .`. Démonstration sans matériel : `python -m demo`.
