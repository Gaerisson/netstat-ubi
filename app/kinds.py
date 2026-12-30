"""Type d'un appareil : choix manuel, puis empreinte UniFi, puis nom et marque. Une déduction est toujours signalée comme telle."""
import re

TYPES = ("phone", "tablet", "laptop", "desktop", "tv", "box", "speaker", "camera", "printer", "console", "nas", "server", "dns", "proxy", "vm", "hypervisor", "network", "router",
         "hub", "iot", "light", "plug", "appliance", "watch", "vacuum", "car", "voip")

# du plus précis au plus général : la première ligne reconnue l'emporte
_RULES = [(t, re.compile(p, re.I)) for t, p in (
    ("vacuum", r"\b(aspirateur|tondeuse|mower|vacuum|robot ?(aspi|vac)\w*|roomba|irobot|roborock|dreame|ecovacs|deebot|rockrobo)"),
    ("watch", r"\b(apple ?watch|galaxy[ -]?watch|smart ?watch|montre|wearable|fitbit|garmin)"),
    ("camera", r"\b(camera|cam[eé]ra|caméra|ip ?cam|cam\d*\b|webcam|doorbell|sonnette|ring llc|portier|interphone|visiophone|reolink|hikvision|dahua|amcrest|ezviz|foscam|wyze(?!.*(bulb|plug|light|lock|sensor|switch|scale|vacuum))|arlo|nvr|surveillance)"),
    ("printer", r"\b(printer|imprimante|epson|brother|lexmark|kyocera|canon|officejet|laserjet|deskjet|ricoh|xerox|npi[0-9a-f]{6}\b|br[wn][0-9a-f]{4,12}\b|3d ?print|bambu|prusa)"),
    ("console", r"\b(playstation|ps[345]\b|xbox|nintendo|switch[ -](oled|lite|2)|game ?console|steam ?deck|sony interactive|consoles?\b)"),
    ("box", r"\b(apple ?tv|chromecast|shield|fire ?(tv|stick)|roku|freebox ?(player|pop|mini|devialet)|set[ -]?top|d[ée]codeur|streaming (box|stick|media)|media player|android ?tv|bbox|livebox ?tv)"),
    ("tv", r"\b(tv|lgwebostv|television|t[ée]l[ée](vision)?|bravia|webos|tizen|smart ?tv|vizio|hisense|tcl|roku ?tv|smart monitor)\b"),
    ("speaker", r"\b(sonos|speaker|enceinte|homepod|echo\b|echo[ -]dot|alexa|google ?home|nest ?(mini|audio|hub)|home ?mini|bose|denon|marantz|soundbar|barre de son|squeeze\w*|audio|yamaha|ampli)"),
    ("nas", r"\b(nas\b|synology|diskstation|qnap|truenas|unraid|asustor|terramaster|network storage)"),
    ("vm", r"\b(virtual machine|machine virtuelle|vm\b|vm[-_ ]?\d+\b|lxc|qemu|kvm\b|proxmox server solutions|vmware,? inc|xensource|virtualbox)"),
    ("hypervisor", r"\b(hyperviseur|hypervisor|proxmox(?! backup)|pve\d*\b|^px\d+\b|esxi|hyper-v|xcp-ng)"),
    ("router", r"\b(freebox ?(server|serveur|ultra|r[ée]volution|delta)|livebox(?! ?tv)|box internet|pfsense|opnsense|openwrt)"),
    ("iot", r"\b(ecoflow|powerstream|power ?station|solaire?s?\b|solar|inverter|lwip\w*|d[ée]t(ecteur|\.)? ?(de )?(fum[ée]e|co2?\b|mouvement)|smoke|volets?\b|shutter|wlan0$|tuya)"),
    ("network", r"^(sw|switch)[-_ ]*(\d|-|$)|^sw[-_ ]"),
    ("dns", r"\b(adguard\w*|pi-?hole|unbound|technitium|blocky|dnsmasq|dns)\b"),
    ("proxy", r"\b((nginx|npm|traefik|caddy|haproxy|squid|swag|envoy)\b|(reverse[ -]?)?proxy\b)"),
    ("server", r"\b(server|serveur|srv\d*\b|docker|portainer|homeassistant|home[ -]assistant|haos|frigate|raspberry|rasp\w*|raspi\w*|debian|ubuntu|linux server|plex|jellyfin|supermicro|idrac|ilo\b)"),
    ("voip", r"\b(voip|ip phone|yealink|grandstream|polycom|snom|dect|gigaset)"),
    ("tablet", r"\bsm-[tx]\d{3}"),
    ("phone", r"\b(iphone|sm-[agsfmn]\d{3}\w*|smart ?phone|phone|t[ée]l[ée]phone|android phone|mobile|pixel|galaxy[ -]?[asz]\d*|oneplus|xiaomi phone|redmi|huawei p\d+|oppo|honor)"),
    ("tablet", r"\b(ipad|tablet|tablette|galaxy[ -]?tab|kindle|e-?reader|liseuse)"),
    ("laptop", r"\b(laptop|notebook|macbook|portable|thinkpad|latitude|surface|zenbook|vivobook|chromebook)"),
    ("light", r"\b(light|lights|lighting|lumi[eè]re|lampe|bulb|ampoule|led|wled|philips ?hue|hue\b|signify|yeelight|nanoleaf|lifx|govee)"),
    ("plug", r"\b(plug|prise|outlet|smart ?switch|shelly|sonoff|tasmota|kasa|tapo ?p\d+|interrupteur|relay|relais)"),
    ("appliance", r"\b(fridge|frigo|r[ée]frig\w*|washer|lave\w*|dryer|s[èe]che\w*|four\b|oven|dishwasher|miele|bosch|electrolux|whirlpool|bsh|thermostat|climatis\w*|clim\b|chaudi[èe]re|heater|radiateur|daikin|netatmo|tado|appliance)"),
    ("car", r"\b(tesla|wallbox|ev ?charger|borne de recharge|evse|voiture|car\b)"),
    ("hub", r"\b((zigbee|z-?wave|matter|thread) (gateway|hub|bridge|passerelle)|(gateway|hub|bridge|passerelle) (zigbee|z-?wave|matter|thread)|smart ?hub|homey|jeedom|domoticz|domotique|home ?automation)"),
    ("router", r"\b(router|routeur|gateway|passerelle|modem|firewall|pare-?feu)"),
    ("network", r"\b(switch|access ?point|borne wi-?fi|ubiquiti|unifi|netgear|mikrotik|tp-?link (sg|eap|archer)|cisco|aruba|zyxel|network|repeater|r[ée]p[ée]teur)"),
    ("iot", r"\b(iot|esp[-_ ]?\w*|espressif|tuya|refoss|smart ?home|sensor|capteur|zigbee|zwave|z-wave|bridge|hub\b|meross|aqara|broadlink|nuki|onduleur|ups\b|alarm\w*|siren|sir[èe]ne)"),
    ("desktop", r"\b(desktop|pc\b|pc-\w+|gaming ?pc|tower|imac|mac ?(mini|studio|pro)|workstation|computer|ordinateur|windows|asrock|asustek|gigabyte|micro-star|msi\b|intel corporate|dell|lenovo|hewlett)"),
)]

# preuves qui priment sur l'empreinte UniFi, souvent fausse pour ces machines : le nom choisi, ou une carte réseau de cette marque
_SURE = {"vm", "hypervisor", "nas"}
_ROLES = {"dns", "proxy"}                                        # un rôle écrit dans le nom dit plus que la machine qui le porte
_SOFTWARE = re.compile(r"\b(portainer|home[ -]?assistant|frigate|srv\d*)\b", re.I)      # jamais le nom d'un objet du commerce

_PLUG = re.compile(r"\b(smart )?(plug|outlet|socket)\b", re.I)      # famille précise : elle passe avant une marque qui vend de tout
_AMAZON = re.compile(r"^amazon tech", re.I)

# ports qui signent un usage, quand ni le nom ni l'empreinte ne parlent ; tous ceux d'une ligne sont exigés
_PORTS = (("hypervisor", {8006}), ("printer", {9100}), ("printer", {515}), ("nas", {5000, 5001}), ("speaker", {1400}), ("box", {8008, 8009}), ("phone", {62078}), ("server", {8123}), ("server", {32400}),
          ("iot", {6053}), ("iot", {6668}), ("desktop", {3389}), ("desktop", {135, 445}), ("camera", {554}))

_VAGUE = re.compile(r"^smart device$", re.I)      # empreinte fourre-tout : la même pour une sonnette, une prise ou une machine virtuelle


def match(text):
    text = str(text or "").replace("_", " ")
    return next((t for t, r in _RULES if r.search(text)), "")


def _by_ports(ports):
    ports = set(ports)
    return next((t for t, need in _PORTS if need <= ports), "")


def _brand(oui):
    return match(oui) or ("speaker" if _AMAZON.search(str(oui or "")) else "")


def _same_brand(c):
    """La carte réseau et le modèle annoncé portent la même marque."""
    words = re.findall(r"\w{3,}", str(c.get("oui") or "").lower())
    return bool(words) and re.search(rf"\b{re.escape(words[0])}\b", str(c.get("model") or "").lower()) is not None


def sound(c):
    """L'appareil sans son empreinte quand elle est fourre-tout et que rien ne l'appuie : ni modèle, ni marque, ni image inventés."""
    if not _VAGUE.search(str(c.get("family") or "")) or c.get("picked") or _same_brand(c):
        return c
    said = match(c.get("model"))
    if said and said in (match(c.get("name")), match(c.get("host"))):
        return c
    return {**c, "model": "", "family": "", "brand": "", "dev": None}


def agree(c):
    """L'appareil sans son modèle quand celui-ci dit autre chose que le type retenu d'après le nom ou la carte réseau."""
    said = match(c.get("model"))
    if c.get("kind") != "guess" or c.get("picked") or not said or said == c["type"]:
        return c
    return {**c, "model": "", "family": "", "brand": "", "dev": None}


def kind(c, forced="", ports=()):
    """(type, source) ; source : manual, unifi, guess ou "" quand rien ne permet de le dire."""
    if forced in TYPES:
        return forced, "manual"
    c = sound(c)
    if (t := match(c.get("name"))) in _ROLES and match(c.get("oui")) != "nas":      # un NAS reste un NAS, une machine virtuelle devient ce qu'elle fait
        return t, "guess"
    for text in (c.get("name"), c.get("oui")):
        if (t := match(text)) in _SURE:
            return t, "guess"
    if _SOFTWARE.search(str(c.get("name") or "").replace("_", " ")):
        return "server", "guess"
    if _PLUG.search(str(c.get("family") or "")):
        return "plug", "unifi"
    for text in (c.get("model"), c.get("family")):       # modèle précis, puis famille donnée par UniFi
        if t := match(text):
            return t, "unifi"
    for t in (*(match(c.get(k)) for k in ("name", "host", "os")), _by_ports(ports), _brand(c.get("oui"))):
        if t:
            return t, "guess"
    return "", ""


# types qu'un nom et une empreinte peuvent se partager sans se contredire
_NEAR = ({"server", "dns", "proxy", "vm", "hypervisor", "nas", "desktop"}, {"laptop", "desktop"}, {"phone", "tablet", "voip"}, {"tv", "box", "speaker", "console"},
         {"router", "network", "hub"}, {"iot", "hub", "light", "plug", "appliance", "vacuum", "car"})


def doubt(c, forced="", ports=()):
    """(raison, autre lecture) ; raison : none (type inconnu), clash (le nom dit autre chose que l'empreinte), brand (la marque seule), "" si le type est sûr."""
    t, how = kind(c, forced, ports)
    if how == "manual":
        return "", ""
    if not t:
        return "none", ""
    named = match(c.get("name")) or match(c.get("host"))
    if how == "unifi" and named and named != t and not any({t, named} <= near for near in _NEAR):
        return "clash", named
    if how == "guess" and t not in _SURE and not any(match(c.get(k)) for k in ("name", "host", "os")) and not _by_ports(ports):
        return "brand", ""
    return "", ""
