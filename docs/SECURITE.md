# Sécurité

NetStat Ubi montre l'activité de tout le réseau. Gardez-le sur votre réseau local, ou derrière un VPN.

## Ce qui protège

- **Observation par défaut** : AdGuard, Home Assistant et les switchs SNMP sont seulement lus, comme Uptime Kuma, Proxmox et NPM. Les actions UniFi sont éteintes tant que vous ne les activez pas.
- **Actions UniFi** : clé d'écriture distincte, code valable 10 minutes, essais limités, origine de la demande vérifiée, aperçu obligatoire, relecture de la passerelle, journal. Un port d'administration ou la passerelle demandent une confirmation renforcée.
- **Secrets** : clé et mots de passe ne sont jamais renvoyés à la page. Changer l'adresse d'une source oblige à ressaisir son secret, qui ne peut donc pas être détourné vers une autre machine.
- **Certificat de la passerelle** : son empreinte est retenue à la première connexion. Si elle change, la clé n'est plus envoyée tant que vous n'avez pas accepté le nouveau certificat.
- **Journal** : seules les adresses acceptées sont écoutées.
- **Mot de passe** : stocké sous forme d'empreinte ; cinq essais par tranche de cinq minutes et par adresse.
- **Accès libre** : la page ne répond qu'à une adresse IP ou à un nom déclaré, pour qu'un site piégé ne puisse pas la lire.
- **Page** : aucun script extérieur ni en ligne, et les modifications venant d'un autre site sont refusées.
- **Paquets** : module éteint au départ, code d'action exigé, jeton à usage unique valable deux minutes, une capture à la fois, effacement au bout d'une heure et à chaque démarrage. Rien n'est envoyé ailleurs, et le contenu n'apparaît ni dans le journal ni dans les alertes.
- **Conteneur** : utilisateur sans privilège, système en lecture seule, mémoire et processeur limités.

## Limites à connaître

- La page est en HTTP : le mot de passe et le code d'action circulent en clair sur le réseau local. Pour du HTTPS, placez un proxy inverse devant et déclarez son nom dans Réglages, Accès.
- Le syslog UniFi en UDP n'est ni chiffré ni authentifié : une machine du réseau peut imiter l'adresse de la passerelle.
- SNMP v2c envoie sa communauté en clair, et SNMPv3 est lu sans chiffrement : préférez v3, un compte en lecture seule propre à NetStat Ubi, et limitez l'accès à son adresse.
- La première connexion à la passerelle ou à un module en HTTPS fait confiance au certificat présenté. En HTTP, sa clé ou son mot de passe circule en clair sur le réseau local.
- NPM n'a pas de clé en lecture seule : créez un compte dédié avec le droit Voir seulement. Pour Proxmox, donnez au jeton le rôle PVEAuditor et rien d'autre.
- Une personne qui peut changer les réglages peut ajouter une sonde vers n'importe quelle adresse que le serveur atteint. Si le réseau n'est pas de confiance, mettez un mot de passe.
- Une capture de paquets peut contenir des mots de passe et des échanges privés. Elle traverse le réseau local en HTTP, non chiffrée. Capturez seulement un réseau dont vous avez la charge, et gardez les fichiers exportés en lieu sûr.
- Le volume `data` contient les secrets en clair, car le programme doit pouvoir s'en servir. Protégez-le ainsi que ses sauvegardes.
- Tant que l'assistant n'est pas terminé, la première personne qui ouvre la page choisit l'accès.

## Mot de passe oublié

```
docker compose stop
docker compose run --rm --no-deps netstat-ubi python -c "import json; p='/data/config.json'; d=json.load(open(p)); d.pop('auth', None); d['setup']=False; json.dump(d, open(p,'w'))"
docker compose start
```

L'assistant redemande alors qui peut ouvrir la page. Les autres réglages et l'historique sont conservés.
