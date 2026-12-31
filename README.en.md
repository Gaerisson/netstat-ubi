<p align="center"><img src="app/static/icon.svg" width="96" alt=""></p>
<h1 align="center">NetStat Ubi</h1>
<p align="center">Your UniFi network, live: who talks to whom, what gets through, what is blocked.<br><a href="README.md">Version française</a></p>

![Overview](docs/images/overview.jpg)

NetStat Ubi queries your UniFi gateway **directly** and receives its firewall log. Every allowed or blocked connection appears in real time. AdGuard Home and Home Assistant can add data, but neither is required.

## What it shows

| Page | Content |
|---|---|
| Overview | A dashboard you compose: key figures, animated traffic map, live Internet links, connections, world map, top consumers, apps, access points and more. Six ready-made templates |
| Live | Table of connections and DNS queries, filter panel (period, device, app, country, port and more), history search, CSV export |
| Usage | Volume received and sent per device over 1 h, 24 h or 7 days, apps, kinds of traffic, countries |
| Devices | Every device with its icon and its own sheet: volumes, apps, destinations, countries, blocks, Wi-Fi signal, throughput; rename, hide, watch |
| Topology | Network map drawn on its own: Internet links, gateway, switches, access points, devices, with throughput, port, speed and PoE; move, rename, group or hide anything |
| DHCP | Ranges, leases, free addresses and conflicts; reserve, change or release an address, rename or block a device |
| Ports | Port forwards of the gateway and their real traffic; open, pause or close, with limited source and duration |
| Network | ISP 1 and ISP 2, 7 days of throughput and latency, access points, switches |
| Security, Blocklist tab | Addresses and networks blocked in both directions by the UniFi gateway, added by hand or taken from known lists (Feodo Tracker, Spamhaus DROP, URLhaus, ThreatFox) sent again every 12 hours; preview, confirmation and undo like the other actions |
| Alerts | Internet down, latency, new device, burst of blocks and more |
| Settings | Everything is set in the page, no file to edit |

- French and English, six themes (four dark, two light), phone screens included.
- Site names in tables open with one click; a blocked site asks for confirmation first.
- Saved views opened by a `/v/name` link, with a full-screen mode for a wall display.
- Optional UniFi actions, off by default: separate write key, code required, preview before each change, check on the gateway, undo.
- Switches of any brand read over SNMP v2c or v3, read-only, if they follow the standard tables.
- Alerts in the page, and to Telegram, ntfy, Discord or any address you choose: minimum severity, quiet hours and a weekly summary.
- Home Assistant over MQTT, off by default: a “NetStat Ubi” device and its entities appear by themselves, with events for your automations and the presence of the devices you choose. Read only.
- Plain Python, no library to install. No data leaves your home except the alerts you configure.

## Try it without hardware

With Python 3.12, an invented network runs on your machine:

```
python -m demo
```

Then open <http://localhost:8095>. `python -m demo --setup` shows the first-start wizard.

## Install

You need Docker with Compose on a machine that stays on, and a UniFi gateway running UniFi Network.

```
git clone https://github.com/Gaerisson/netstat-ubi.git
cd netstat-ubi
docker compose up -d --build
```

Open `http://MACHINE-ADDRESS:8095`. First choose who may open the page: open on your network (default) or with a password. The wizard then has three steps:

1. **Your gateway**: its address is searched for you (.1 and .254 of the network); you only paste a key created in UniFi Network, Integrations, Create New API Key. The key has the rights of the account that creates it: use a view-only account.
2. **The firewall log**: it provides the live connections. The UniFi settings are described below.
3. **The extras**: a button searches a private network for AdGuard Home, Proxmox, Nginx Proxy Manager, Uptime Kuma and Home Assistant, without trying any credential. Optional, like the theme.

Complete the wizard right after starting: until then, the first person to open the page chooses the access.

### Set up the log in UniFi

1. Settings, CyberSecure, Traffic Logging. For Activity Logging, choose **SIEM Server**.
2. Enter the address of the Docker machine and port **5514**.
3. In Contents, keep Gateway, Security Detections and Firewall Default Policy.
4. Tick **Syslog Logging** on the blocking rules you want to see.
5. To see allowed connections too: in Policy Engine, create an Internal to External rule, Allow, **New** state only, with Syslog Logging. Place it **after** your blocking rules: placed before them, it would let through what they block.

Menu names may change between UniFi Network versions (checked on 11.1).

### Nothing shows up in Live?

- Settings, Log tells whether messages arrive. If they come from an unknown address, a button lets you accept it. Docker sometimes replaces the gateway address with its own.
- Port 5514 must be open for **UDP** on the Docker machine.
- A rule without Syslog Logging produces no line.

## Update and back up

```
git pull
docker compose up -d --build
```

Settings and history live in the `data` volume and are kept. This volume contains your UniFi key: treat its backups like a password. `docker compose down -v` erases it for good.

## More

The detailed documentation is in French: [configuration](docs/CONFIGURATION.md), [security](docs/SECURITE.md), [architecture](docs/ARCHITECTURE.md), and [INSTALL-IA.md](INSTALL-IA.md), a guide to hand to an AI assistant so it installs NetStat Ubi on another machine.

Independent project, not affiliated with Ubiquiti Inc. UniFi is a trademark of Ubiquiti.
