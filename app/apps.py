"""Reconnaît l'application d'après le nom de domaine, et le type de communication d'après le port.

Une demande vers « googlevideo.com » est rangée sous YouTube : c'est une déduction, affichée comme telle, jamais un volume.
"""
# identifiant | nom | catégorie | couleur | domaines (le domaine et ses sous-domaines)
_T = """
youtube|YouTube|video|ff0033|youtube.com ytimg.com googlevideo.com youtu.be youtube-nocookie.com youtubei.googleapis.com yt3.ggpht.com
netflix|Netflix|video|e50914|netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net netflix.net
disney|Disney+|video|1a6dff|disneyplus.com disney-plus.net dssott.com bamgrid.com disneystreaming.com
primevideo|Prime Video|video|00a8e1|primevideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net atv-ps.amazon.com
twitch|Twitch|video|9146ff|twitch.tv ttvnw.net jtvnw.net live-video.net
max|HBO Max|video|7b3fe4|max.com hbomax.com hbo.com
canal|Canal+|video|5a5a66|canalplus.com canal-plus.com canal-plus.net canalplus-cdn.net
molotov|Molotov|video|f7b500|molotov.tv
tf1|TF1+|video|2b5bd7|tf1.fr tf1info.fr
francetv|France TV|video|2c5cff|france.tv francetelevisions.fr ftven.fr
m6|M6+|video|d6336c|m6.fr m6web.fr 6play.fr 6cloud.fr
arte|Arte|video|fa481c|arte.tv
crunchyroll|Crunchyroll|video|f47521|crunchyroll.com vrv.co
appletv|Apple TV|video|6b7280|tv.apple.com
dailymotion|Dailymotion|video|0a84ff|dailymotion.com dmcdn.net
vimeo|Vimeo|video|1ab7ea|vimeo.com vimeocdn.com
plex|Plex|video|e5a00d|plex.tv plex.direct plexapp.com
jellyfin|Jellyfin|video|8f5fd6|jellyfin.org
roku|Roku|video|7b2fbf|roku.com
iptv|IPTV|video|64748b|epg.best
paramount|Paramount+|video|0064ff|paramountplus.com pplusstatic.com cbsivideo.com
rmc|RMC BFM Play|video|e3001b|rmcbfmplay.com bfmtv.com rmcsport.tv nextradiotv.com
adn|ADN|video|0a7bd1|animationdigitalnetwork.fr animationdigitalnetwork.com
dazn|DAZN|video|c8d400|dazn.com dazn-api.com
rakutentv|Rakuten TV|video|bf0000|rakuten.tv
emby|Emby|video|52b54b|emby.media
spotify|Spotify|music|1db954|spotify.com scdn.co spotifycdn.com spotifycdn.net pscdn.co
deezer|Deezer|music|a238ff|deezer.com dzcdn.net
applemusic|Apple Music|music|fa2d48|music.apple.com
soundcloud|SoundCloud|music|ff5500|soundcloud.com sndcdn.com
tidal|TIDAL|music|475569|tidal.com
qobuz|Qobuz|music|2563eb|qobuz.com
sonos|Sonos|music|78716c|sonos.com
radiofrance|Radio France|music|e4002b|radiofrance.fr radiofrance.com
bose|Bose|music|5a5a66|bose.com bose.io
discord|Discord|call|5865f2|discord.com discord.gg discordapp.com discordapp.net discord.media discordcdn.com
whatsapp|WhatsApp|call|25d366|whatsapp.net whatsapp.com
telegram|Telegram|call|2aabee|telegram.org t.me telegram.me
signal|Signal|call|3a76f0|signal.org whispersystems.org
messenger|Messenger|call|0a7cff|messenger.com m.me
teams|Microsoft Teams|call|6264a7|teams.microsoft.com teams.live.com teams.cloud.microsoft lync.com
skype|Skype|call|00aff0|skype.com
zoom|Zoom|call|0b5cff|zoom.us zoom.com zoomgov.com
meet|Google Meet|call|00897b|meet.google.com meet.googleapis.com
slack|Slack|call|611f69|slack.com slack-edge.com slack-msgs.com slackb.com
webex|Webex|call|07c1e4|webex.com wbx2.com
viber|Viber|call|7360f2|viber.com
facebook|Facebook|social|1877f2|facebook.com facebook.net fbcdn.net fb.com fbsbx.com
instagram|Instagram|social|e1306c|instagram.com cdninstagram.com
threads|Threads|social|525252|threads.net threads.com
tiktok|TikTok|social|fe2c55|tiktok.com tiktokcdn.com tiktokv.com tiktokcdn-us.com tiktokcdn-eu.com byteoversea.com ibytedtos.com ttwstatic.com musical.ly
snapchat|Snapchat|social|d9b800|snapchat.com sc-cdn.net snap.com sc-gw.com sc-static.net snapkit.com
x|X|social|536471|twitter.com x.com twimg.com t.co
reddit|Reddit|social|ff4500|reddit.com redd.it redditmedia.com redditstatic.com
pinterest|Pinterest|social|e60023|pinterest.com pinimg.com pinterest.fr
linkedin|LinkedIn|social|0a66c2|linkedin.com licdn.com
bluesky|Bluesky|social|1185fe|bsky.app bsky.social bsky.network
steam|Steam|game|4b7ba6|steampowered.com steamcommunity.com steamstatic.com steamcontent.com steamserver.net steamusercontent.com steamgames.com s.team
epic|Epic Games|game|52525b|epicgames.com epicgames.dev unrealengine.com fortnite.com ol.epicgames.com easyanticheat.net
xbox|Xbox|game|107c10|xboxlive.com xbox.com xboxservices.com gamepass.com
playstation|PlayStation|game|0070d1|playstation.com playstation.net sonyentertainmentnetwork.com
nintendo|Nintendo|game|e60012|nintendo.net nintendo.com nintendo.eu nintendowifi.net
riot|Riot Games|game|d13639|riotgames.com riotcdn.net leagueoflegends.com playvalorant.com pvp.net
blizzard|Battle.net|game|148eff|battle.net blizzard.com blzstatic.cn blz-contentstack.com
ea|EA|game|ff4747|ea.com origin.com eaassets-a.akamaihd.net dice.se
ubisoft|Ubisoft|game|0b6ddf|ubisoft.com ubi.com ubisoftconnect.com
rockstar|Rockstar Games|game|d99200|rockstargames.com rsg.sc
roblox|Roblox|game|3b82f6|roblox.com rbxcdn.com
minecraft|Minecraft|game|5a9e3a|minecraft.net mojang.com minecraftservices.com
gog|GOG|game|86328a|gog.com gog-statics.com
activision|Activision|game|64748b|activision.com callofduty.com demonware.net
supercell|Supercell|game|0ea5e9|supercell.com supercell.net clashofclans.com clashroyaleapp.com
geforcenow|GeForce NOW|game|76b900|nvidiagrid.net geforcenow.com
parsec|Parsec|game|6f5cff|parsec.app parsecgaming.com
gmail|Gmail|mail|ea4335|gmail.com mail.google.com imap.gmail.com smtp.gmail.com
outlook|Outlook|mail|0f6cbd|outlook.com outlook.office365.com outlook.office.com hotmail.com
proton|Proton|mail|6d4aff|proton.me protonmail.com protonmail.ch
icloudmail|iCloud Mail|mail|3b9cff|mail.me.com
yahoo|Yahoo|mail|6001d2|yahoo.com yimg.com yahoodns.net
drive|Google Drive|cloud|1fa463|drive.google.com docs.google.com drive.googleapis.com
gphotos|Google Photos|cloud|fbbc04|photos.google.com photoslibrary.googleapis.com
onedrive|OneDrive|cloud|0364b8|onedrive.com onedrive.live.com 1drv.com 1drv.ms sharepoint.com storage.live.com
dropbox|Dropbox|cloud|0061ff|dropbox.com dropboxapi.com dropboxstatic.com dropboxusercontent.com
icloud|iCloud|cloud|3b9cff|icloud.com icloud-content.com apple-cloudkit.com
mega|MEGA|cloud|d9272e|mega.nz mega.co.nz mega.io
synology|Synology|cloud|2f6fed|synology.com synology.me quickconnect.to
qnap|QNAP|cloud|0d76bd|qnap.com myqnapcloud.com
notion|Notion|cloud|6b7280|notion.so notion.com notion-static.com
figma|Figma|cloud|a259ff|figma.com
canva|Canva|cloud|00c4cc|canva.com
trello|Trello|cloud|0079bf|trello.com
adobe|Adobe|cloud|fa0f00|adobe.com adobe.io typekit.net adobelogin.com adobedtm.com
infomaniak|Infomaniak|cloud|0098ff|infomaniak.com infomaniak.ch kdrive.com
github|GitHub|dev|6e5494|github.com githubusercontent.com githubassets.com github.io ghcr.io githubcopilot.com
gitlab|GitLab|dev|fc6d26|gitlab.com gitlab-static.net
docker|Docker|dev|2496ed|docker.com docker.io
npm|npm|dev|cb3837|npmjs.org npmjs.com
vscode|VS Code|dev|0078d4|visualstudio.com vscode-cdn.net vsassets.io
pypi|PyPI|dev|3775a9|pypi.org pythonhosted.org
stackoverflow|Stack Overflow|dev|f48024|stackoverflow.com stackexchange.com sstatic.net
portainer|Portainer|dev|13bef9|portainer.io
claude|Claude|ai|d97757|anthropic.com claude.ai claude.com claudeusercontent.com
chatgpt|ChatGPT|ai|10a37f|openai.com chatgpt.com oaistatic.com oaiusercontent.com
gemini|Gemini|ai|4796e3|gemini.google.com generativelanguage.googleapis.com aistudio.google.com
perplexity|Perplexity|ai|20808d|perplexity.ai
mistral|Mistral|ai|fa520f|mistral.ai
copilot|Copilot|ai|0d9488|copilot.microsoft.com
huggingface|Hugging Face|ai|ffb000|huggingface.co hf.co hf.space
deepseek|DeepSeek|ai|4d6bfe|deepseek.com
grok|Grok|ai|6b7280|grok.com x.ai
cursor|Cursor|ai|7c7c88|cursor.com cursor.sh
ollama|Ollama|ai|7c7c88|ollama.com ollama.ai
windows|Windows Update|system|0078d4|windowsupdate.com update.microsoft.com delivery.mp.microsoft.com dl.delivery.mp.microsoft.com do.dsp.mp.microsoft.com
microsoft|Microsoft|system|737373|microsoft.com windows.com windows.net live.com msftconnecttest.com msftncsi.com office.com office.net office365.com microsoftonline.com msauth.net azureedge.net azure.com msn.com s-microsoft.com trafficmanager.net
apple|Apple|system|8e8e93|apple.com mzstatic.com cdn-apple.com aaplimg.com apple-dns.net
google|Google|system|4285f4|google.com google.fr gstatic.com googleapis.com googleusercontent.com ggpht.com gvt1.com gvt2.com gvt3.com goog android.com googlezip.net
playstore|Google Play|system|01875f|play.google.com play.googleapis.com play-fe.googleapis.com android.clients.google.com
samsung|Samsung|system|1428a0|samsung.com samsungcloud.com samsungapps.com samsungosp.com samsungelectronics.com samsungcloudsolution.com samsungcloudsolution.net samsungotn.net samsungiotcloud.com samsungdm.com
xiaomi|Xiaomi|system|ff6900|xiaomi.com mi.com miui.com xiaomi.net
huawei|Huawei|system|cf0a2c|huawei.com hicloud.com dbankcloud.com
ubuntu|Ubuntu|system|e95420|ubuntu.com canonical.com snapcraft.io launchpad.net
debian|Debian|system|a80030|debian.org
nvidia|NVIDIA|system|76b900|nvidia.com
eset|ESET|security|0096a1|eset.com e5.sk
kaspersky|Kaspersky|security|009982|kaspersky.com kaspersky-labs.com
bitdefender|Bitdefender|security|ed1c24|bitdefender.com bitdefender.net
malwarebytes|Malwarebytes|security|0d3ecc|malwarebytes.com mbamupdates.com
adguard|AdGuard|security|67b279|adguard.com adguard-dns.com adguard-dns.io adtidy.org
bitwarden|Bitwarden|security|175ddc|bitwarden.com bitwarden.net
letsencrypt|Certificats|security|f4b400|letsencrypt.org lencr.org digicert.com sectigo.com globalsign.com usertrust.com
crowdsec|CrowdSec|security|f59e0b|crowdsec.net
nordvpn|NordVPN|vpn|4687ff|nordvpn.com nordcdn.com
windscribe|Windscribe|vpn|55a4f5|windscribe.com
mullvad|Mullvad|vpn|c99a00|mullvad.net
expressvpn|ExpressVPN|vpn|da3940|expressvpn.com
tailscale|Tailscale|vpn|64748b|tailscale.com tailscale.io
zerotier|ZeroTier|vpn|d99200|zerotier.com
homeassistant|Home Assistant|iot|18bcf2|home-assistant.io nabucasa.com nabu.casa
alexa|Alexa|iot|00a7ce|alexa.amazon.com alexa.com avs-alexa-eu.amazon.com device-metrics-us.amazon.com amazonalexa.com alexa.a2z.com
googlehome|Google Home|iot|4285f4|home.google.com nest.com dropcam.com clients3.google.com
hue|Philips Hue|iot|0b63c4|meethue.com philips-hue.com
tuya|Tuya|iot|ff4800|tuyaeu.com tuyaus.com tuyacn.com tuya.com tuyain.com
shelly|Shelly|iot|4495d1|shelly.cloud shelly.com
tapo|TP-Link Tapo|iot|36b5bc|tplinkcloud.com tp-link.com tapo.com tplinknbu.com
ring|Ring|iot|1c9ad6|ring.com
netatmo|Netatmo|iot|64748b|netatmo.com netatmo.net
ewelink|eWeLink|iot|2a82e4|ewelink.cc coolkit.cc coolkit.cn
smartthings|SmartThings|iot|15bfff|smartthings.com
ezviz|EZVIZ|iot|1e88e5|ezvizlife.com ezviz.com
reolink|Reolink|iot|1666c0|reolink.com
roborock|Roborock|iot|e11d48|roborock.com
lgtv|LG|iot|a50034|lgtvsdp.com lgtvcommon.com lgappstv.com lge.com lgthinq.com lgsmartad.com
sonytv|Sony|iot|52525b|sony.com sony.net sonycoresdk.com
firetv|Fire TV|iot|ff9900|amazonvideo.com firetvcaptiveportal.com
ecoflow|EcoFlow|iot|1fb6a6|ecoflow.com
govee|Govee|iot|00a9ff|govee.com
meross|Meross|iot|3b82f6|meross.com
nuki|Nuki|iot|ff8a00|nuki.io
aqara|Aqara|iot|3b82f6|aqara.com aqara.cn
homeconnect|Home Connect|iot|00a0dc|home-connect.com
dyson|Dyson|iot|7c5cff|dyson.com dyson.fr cp.dyson.com
somfy|Somfy|iot|fab800|somfy.com overkiz.com
legrand|Legrand|iot|e2001a|legrand.com
philips|Philips|iot|0b5ed7|philips.com
blink|Blink|iot|2f80ed|immedia-semi.com blinkforhome.com
arlo|Arlo|iot|00a651|arlo.com
eufy|Eufy|iot|1f9bff|eufylife.com eufy.com
dreame|Dreame|iot|b08d57|dreame.tech
ecovacs|Ecovacs|iot|0a7bd1|ecovacs.com ecouser.net
switchbot|SwitchBot|iot|e4002b|switch-bot.com
espressif|Espressif|iot|e7352c|espressif.com
linky|Enedis|iot|2f9e44|enedis.fr
ubiquiti|Ubiquiti|system|006fff|ui.com ubnt.com unifi-ai.com
netgear|NETGEAR|system|5b2b82|netgear.com
anydesk|AnyDesk|system|ef443b|anydesk.com
teamviewer|TeamViewer|system|0e8ee9|teamviewer.com
rustdesk|RustDesk|system|1a8cff|rustdesk.com
ntp|Horloge (NTP)|system|94a3b8|pool.ntp.org ntp.org time.nist.gov
logitech|Logitech|system|00b8fc|logitech.com logitech.io logi.com logitechg.com
razer|Razer|system|44d62c|razer.com razerzone.com razersynapse.com
corsair|Corsair|system|c9b400|corsair.com
hp|HP|system|0096d6|hp.com hpconnected.com hpsmart.com
canon|Canon|system|cc0000|canon.com canon-europe.com canon.fr
epson|Epson|system|1a4fb4|epson.com epson.net epsonconnect.com
brother|Brother|system|1a4fb4|brother.com brother.co.jp
intel|Intel|system|0071c5|intel.com
amd|AMD|system|ed1c24|amd.com
dell|Dell|system|007db8|dell.com dellcdn.com
lenovo|Lenovo|system|e2231a|lenovo.com
oppo|OPPO / OnePlus|system|00a368|oppomobile.com heytapmobile.com heytapdl.com oneplus.com oppo.com
proxmox|Proxmox|system|e57000|proxmox.com
amazon|Amazon|shop|ff9900|amazon.com amazon.fr amazon.de amazon.co.uk media-amazon.com ssl-images-amazon.com images-amazon.com amazon-adsystem.com
aliexpress|AliExpress|shop|e43225|aliexpress.com alicdn.com aliexpress-media.com
ebay|eBay|shop|0064d2|ebay.com ebay.fr ebayimg.com ebaystatic.com
leboncoin|leboncoin|shop|ec5a13|leboncoin.fr leboncoin.io
vinted|Vinted|shop|09b1ba|vinted.fr vinted.net vinted.com
temu|Temu|shop|fb7701|temu.com kwcdn.com
paypal|PayPal|shop|003087|paypal.com paypalobjects.com
cdiscount|Cdiscount|shop|0a7bd1|cdiscount.com
fnac|Fnac Darty|shop|e1a925|fnac.com darty.com fnac-static.com
shopify|Shopify|shop|7ab55c|shopify.com shopifycdn.com myshopify.com
shein|Shein|shop|6b7280|shein.com ltwebstatic.com
stripe|Stripe|shop|635bff|stripe.com stripe.network
wero|Wero|shop|c9b400|wero-wallet.eu
klarna|Klarna|shop|ff8fb5|klarna.com klarnacdn.net
wikipedia|Wikipédia|web|71717a|wikipedia.org wikimedia.org
cloudflare|Cloudflare|web|f38020|cloudflare.com cloudflare-dns.com cloudflareinsights.com cloudflare.net one.one.one.one
aws|Amazon AWS|web|ff9900|amazonaws.com cloudfront.net awsglobalaccelerator.com
akamai|Akamai|web|0096d6|akamai.net akamaized.net akamaiedge.net akamaihd.net edgekey.net edgesuite.net
fastly|Fastly|web|ff282d|fastly.net fastlylb.net
ovh|OVH|web|000e9c|ovh.com ovh.net ovhcloud.com
speedtest|Speedtest|web|0891b2|speedtest.net ookla.com ooklaserver.net fast.com
waze|Waze|web|05c8f7|waze.com
maps|Google Maps|web|34a853|maps.google.com maps.googleapis.com maps.gstatic.com
deepl|DeepL|web|0f2b46|deepl.com
mozilla|Firefox|web|ff7139|mozilla.org mozilla.com mozilla.net firefox.com mozgcp.net
orange|Orange|web|ff7900|orange.fr orange.com woopic.com wanadoo.fr
free|Free|web|cd1e25|free.fr freebox.fr free-mobile.fr
sfr|SFR|web|e2001a|sfr.fr sfr.net
bouygues|Bouygues Telecom|web|0b7bc1|bouyguestelecom.fr bbox.fr
proximus|Proximus|web|5c2d91|proximus.be skynet.be
bing|Bing|web|008373|bing.com bing.net
duckduckgo|DuckDuckGo|web|de5833|duckduckgo.com
brave|Brave|web|fb542b|brave.com bravesoftware.com
opera|Opera|web|ff1b2d|opera.com operacdn.com opera-api.com
ads|Publicité et mesure|ads|94a3b8|doubleclick.net googlesyndication.com googletagmanager.com google-analytics.com googleadservices.com app-measurement.com crashlytics.com adjust.com appsflyer.com appsflyersdk.com criteo.com criteo.net taboola.com outbrain.com adnxs.com scorecardresearch.com unity3d.com applovin.com applvn.com branch.io sentry.io hotjar.com clarity.ms smartadserver.com pubmatic.com rubiconproject.com
bittorrent|BitTorrent|file|2f7ed8|bittorrent.com utorrent.com opentrackr.org tracker.openbittorrent.com
wetransfer|WeTransfer|file|409fff|wetransfer.com wetransfer.net
"""
APPS, _BY = {}, {}
for _l in _T.strip().splitlines():
    _i, _n, _c, _k, _d = _l.split("|")
    APPS[_i] = [_n, _c, _k]
    for _x in _d.split():
        _BY[_x] = _i

_WEB = {80, 443, 8080, 8443, 0}
_CAT = {"video": "media", "music": "media", "call": "call", "game": "game", "mail": "mail", "cloud": "file", "file": "file", "vpn": "vpn", "iot": "iot"}
_PORT = {}
for _y, _p in {
    "dns": (53, 853, 5353, 5355), "mail": (25, 110, 143, 465, 587, 993, 995, 4190), "time": (123,),
    "file": (20, 21, 69, 137, 138, 139, 445, 548, 873, 2049, 3260, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 51413),
    "vpn": (500, 1194, 1701, 1723, 4500, 51820, 41641), "remote": (22, 23, 3389, 5900, 5901, 5938, 7070, 5985, 5986),
    "call": (3478, 3479, 3480, 3481, 5060, 5061, 5349, 19302, 19305), "iot": (1883, 8883, 5683, 6053, 8123, 1400, 6668),
    "media": (554, 1935, 8554, 32400, 8096, 8920, 8009, 7000, 7001),
    "game": (3074, 25565, 19132, 27015, 27016, 27017, 27018, 27019, 27020, 27036, 3659, 9308),
    "admin": (161, 162, 514, 1900, 67, 68, 389, 636, 88, 9100, 631, 8006, 9443, 10050, 10051)}.items():
    for _q in _p:
        _PORT[_q] = _y
TALKS = ("web", "media", "call", "game", "mail", "file", "vpn", "remote", "iot", "dns", "time", "admin", "other")


def app_of(dom):
    """Identifiant de l'application, ou "" : le domaine doit être celui de la table ou l'un de ses sous-domaines."""
    dom = (dom or "").lower().rstrip(".")
    while dom:
        if dom in _BY:
            return _BY[dom]
        dom = dom.partition(".")[2]
    return ""


def talk(port, proto="", app=""):
    """Type de communication : le port d'abord, l'application quand le port est celui du Web."""
    port = port or 0
    if port in _WEB:
        kind = _CAT.get(APPS[app][1]) if app in APPS else None
        return kind or ("web" if port else "other")
    if port in _PORT:
        return _PORT[port]
    kind = _CAT.get(APPS[app][1]) if app in APPS else None
    return kind or "other"
