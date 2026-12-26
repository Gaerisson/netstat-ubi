"""Type d'un appareil : choix manuel, puis empreinte UniFi, puis nom et marque. Une déduction est toujours signalée comme telle."""
import re

TYPES = ("phone", "tablet", "laptop", "desktop", "tv", "box", "speaker", "camera", "printer", "console", "nas", "server", "network",
         "iot", "light", "plug", "appliance", "watch", "vacuum", "car", "voip")

# du plus précis au plus général : la première ligne reconnue l'emporte
_RULES = [(t, re.compile(p, re.I)) for t, p in (
    ("vacuum", r"\b(aspirateur|vacuum|robot ?(aspi|vac)\w*|roomba|irobot|roborock|dreame|ecovacs|deebot|rockrobo)"),
    ("watch", r"\b(apple ?watch|galaxy[ -]?watch|smart ?watch|montre|wearable|fitbit|garmin)"),
    ("camera", r"\b(camera|cam[eé]ra|caméra|ip ?cam|cam\d*\b|webcam|doorbell|sonnette|reolink|hikvision|dahua|amcrest|ezviz|foscam|wyze|arlo|nvr|surveillance)"),
    ("printer", r"\b(printer|imprimante|epson|brother|lexmark|kyocera|canon|officejet|laserjet|deskjet|ricoh|xerox|3d ?print|bambu|prusa)"),
    ("console", r"\b(playstation|ps[345]\b|xbox|nintendo|switch[ -](oled|lite|2)|game ?console|steam ?deck|sony interactive|consoles?\b)"),
    ("box", r"\b(apple ?tv|chromecast|shield|fire ?(tv|stick)|roku|freebox ?(player|pop|mini|devialet)|set[ -]?top|d[ée]codeur|streaming (box|stick|media)|media player|android ?tv|bbox|livebox ?tv)"),
    ("tv", r"\b(tv|television|t[ée]l[ée](vision)?|bravia|webos|tizen|smart ?tv|vizio|hisense|tcl|roku ?tv)\b"),
    ("speaker", r"\b(sonos|speaker|enceinte|homepod|echo\b|echo[ -]dot|alexa|google ?home|nest ?(mini|audio|hub)|home ?mini|bose|denon|marantz|soundbar|barre de son|squeeze\w*|audio|yamaha|ampli)"),
    ("nas", r"\b(nas\b|synology|diskstation|qnap|truenas|unraid|asustor|terramaster|network storage)"),
    ("server", r"\b(server|serveur|proxmox|pve\d*|px\d+\b|esxi|docker|portainer|homeassistant|home[ -]assistant|haos|adguard|pihole|pi-hole|frigate|raspberry|rasp\w*|raspi\w*|debian|ubuntu|linux server|virtual machine|vm\b|lxc|plex|jellyfin|supermicro|idrac|ilo\b)"),
    ("voip", r"\b(voip|ip phone|yealink|grandstream|polycom|snom|dect|gigaset)"),
    ("phone", r"\b(iphone|smart ?phone|phone|t[ée]l[ée]phone|android phone|mobile|pixel|galaxy[ -]?[asz]\d*|oneplus|xiaomi phone|redmi|huawei p\d+|oppo|honor)"),
    ("tablet", r"\b(ipad|tablet|tablette|galaxy[ -]?tab|kindle|e-?reader|liseuse)"),
    ("laptop", r"\b(laptop|notebook|macbook|portable|thinkpad|latitude|surface|zenbook|vivobook|chromebook)"),
    ("light", r"\b(light|lights|lighting|lumi[eè]re|lampe|bulb|ampoule|led|wled|philips ?hue|hue\b|signify|yeelight|nanoleaf|lifx|govee)"),
    ("plug", r"\b(plug|prise|outlet|smart ?switch|shelly|sonoff|tasmota|kasa|tapo ?p\d+|interrupteur|relay|relais)"),
    ("appliance", r"\b(fridge|frigo|r[ée]frig\w*|washer|lave\w*|dryer|s[èe]che\w*|four\b|oven|dishwasher|miele|bosch|electrolux|whirlpool|bsh|thermostat|climatis\w*|clim\b|chaudi[èe]re|heater|radiateur|daikin|netatmo|tado|appliance)"),
    ("car", r"\b(tesla|wallbox|ev ?charger|borne de recharge|evse|voiture|car\b)"),
    ("network", r"\b(router|routeur|switch|access ?point|gateway|passerelle|ubiquiti|unifi|netgear|mikrotik|tp-?link (sg|eap|archer)|cisco|aruba|zyxel|network|repeater|r[ée]p[ée]teur|freebox ?(server|serveur)|modem|firewall)"),
    ("iot", r"\b(iot|esp[-_ ]?\w*|espressif|tuya|smart ?home|sensor|capteur|zigbee|zwave|z-wave|homey|home ?automation|bridge|hub\b|meross|aqara|broadlink|nuki|alarm\w*|siren|sir[èe]ne)"),
    ("desktop", r"\b(desktop|pc\b|pc-\w+|gaming ?pc|tower|imac|mac ?(mini|studio|pro)|workstation|computer|ordinateur|bureau|windows|asrock|asustek|gigabyte|micro-star|msi\b|intel corporate|dell|lenovo|hewlett)"),
)]


def match(text):
    text = str(text or "").replace("_", " ")
    return next((t for t, r in _RULES if r.search(text)), "")


def kind(c, forced=""):
    """(type, source) ; source : manual, unifi, guess ou "" quand rien ne permet de le dire."""
    if forced in TYPES:
        return forced, "manual"
    for text in (c.get("model"), c.get("family")):       # modèle précis, puis famille donnée par UniFi
        if t := match(text):
            return t, "unifi"
    for text in (c.get("name"), c.get("host"), c.get("os"), c.get("oui")):
        if t := match(text):
            return t, "guess"
    return "", ""
