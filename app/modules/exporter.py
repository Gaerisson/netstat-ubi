"""PC et serveurs : système, processeur, mémoire, disques, réseau et services lus sur /metrics de windows_exporter ou node_exporter. Lecture seule, sans compte."""
import re
import time
from collections import deque
from urllib.parse import urlsplit
from ..net import Client, Motif
from ..sources import Poller
from .kuma import metrics

WANT = ("windows_os_", "windows_system_", "windows_cpu_", "windows_memory_", "windows_logical_disk_", "windows_net_bytes_", "windows_service_", "windows_thermalzone_temperature_celsius",
        "windows_pagefile_", "node_uname_info", "node_os_info", "node_boot_time_seconds", "node_procs_",
        "node_cpu_", "node_memory_Mem", "node_load1", "node_filesystem_", "node_reboot_required",
        "node_memory_Swap", "node_network_receive_bytes_total", "node_network_transmit_bytes_total", "node_hwmon_temp_celsius", "node_thermal_zone_temp", "node_systemd_unit_state")
FAKE = {"tmpfs", "devtmpfs", "overlay", "squashfs", "ramfs", "iso9660", "nsfs", "autofs", "proc", "sysfs", "fuse.lxcfs", "efivarfs"}      # vues en mémoire ou en lecture seule, pas des disques
IDLE = ("idle", "iowait")
# cartes qui recomptent le trafic d'une autre : ponts, conteneurs, machines virtuelles, VPN, réseaux virtuels
TWICE = re.compile(r"lo$|docker|veth|br|vmbr|virbr|bond|team|tap|tun|wg|fw|cni|flannel|cali|ifb|dummy|.*[.@]|.*(virtual|loopback|isatap|teredo|miniport|vpn|tap-|wintun|kernel debug)", re.I)
HOUR = 180          # lectures gardées : une heure, à une toutes les vingt secondes


class Exporter(Poller):
    period = 20

    def __init__(self, url, fetch=None, period=None, pin="", on_pin=None):
        super().__init__(period)
        self.path = "" if urlsplit(url).path.strip("/") else "/metrics"
        self.fetch = fetch or Client(url, {}, cap=8 << 20, pin=pin, on_pin=on_pin)
        self.net, self.last, self.wire, self.clock, self.hist = None, None, None, time.monotonic, deque(maxlen=HOUR)

    def _cpu(self, rows):
        """Part occupée entre deux lectures : les compteurs ne font que monter, sauf après un redémarrage."""
        now = (sum(v for l, v in rows if l.get("mode") in IDLE), sum(v for l, v in rows if l.get("mode") not in ("guest", "guest_nice")))
        old, self.last = self.last, now
        if not old or now[1] <= old[1] or now[0] < old[0]:
            return None
        return round(min(1, max(0, 1 - (now[0] - old[0]) / (now[1] - old[1]))), 4)

    def _rate(self, *ways):
        """Débit reçu et envoyé, en octets par seconde, entre deux lectures des vraies cartes."""
        now = (self.clock(), *(sum(v for l, v in rows if not TWICE.match(l.get("nic") or l.get("device") or "")) if rows else None for rows in ways))
        old, self.wire = self.wire, now
        if not old or None in old or None in now or now[0] <= old[0] or any(b < a for a, b in zip(old, now)):
            return None, None
        return tuple(int((b - a) / (now[0] - old[0])) for a, b in zip(old[1:], now[1:]))

    def poll(self):
        text = self.fetch.send("GET", self.path).decode("utf-8", "replace")
        m = {}
        for name, l, v in metrics("\n".join(x for x in text.splitlines() if x.startswith(WANT))):
            m.setdefault(name, []).append((l, v))
        rows = lambda *names: next((m[n] for n in names if n in m), [])
        val = lambda *names: next((v for _, v in rows(*names)), None)
        tag = lambda name, key, n=100: next((l.get(key, "")[:n] for l, _ in rows(name)), "")
        whole = lambda v: None if v is None else int(v)
        if "windows_os_info" in m or "windows_cpu_logical_processor" in m:
            kind, times = "windows", rows("windows_cpu_time_seconds_total", "windows_cpu_time_total")
            build = ".".join(x for x in (tag("windows_os_info", "version"), tag("windows_os_info", "revision")) if x)
            d = {"host": tag("windows_os_hostname", "hostname"), "os": tag("windows_os_info", "product"), "build": build, "model": "",
                 "cores": whole(val("windows_cpu_logical_processor")), "procs": whole(val("windows_system_processes", "windows_os_processes")), "load": None,
                 "boot": val("windows_system_boot_time_timestamp", "windows_system_boot_time_timestamp_seconds", "windows_system_system_up_time")}
            total, free = val("windows_memory_physical_total_bytes", "windows_cs_physical_memory_bytes"), val("windows_memory_available_bytes", "windows_memory_physical_free_bytes")
            size, left = rows("windows_logical_disk_size_bytes"), rows("windows_logical_disk_free_bytes")
            disk = lambda l: l.get("volume", "") if len(l.get("volume", "")) == 2 and l["volume"][1] == ":" else ""
            again = any(v for _, v in rows("windows_os_reboot_required"))
            wire = rows("windows_net_bytes_received_total"), rows("windows_net_bytes_sent_total")
            swap, spare = val("windows_pagefile_limit_bytes"), val("windows_pagefile_free_bytes")
            auto = {l.get("name") for l, v in rows("windows_service_start_mode") if v and l.get("start_mode") == "auto"}
            said = {l.get("name"): l.get("display_name") for l, _ in rows("windows_service_info")}
            state = rows("windows_service_state")
            failed = [said.get(l.get("name")) or l.get("name", "") for l, v in state if v and l.get("state") == "stopped" and l.get("name") in auto]
        elif "node_uname_info" in m or "node_cpu_seconds_total" in m:
            kind, times = "linux", rows("node_cpu_seconds_total")
            d = {"host": tag("node_uname_info", "nodename"), "os": tag("node_os_info", "pretty_name") or tag("node_uname_info", "sysname"), "build": tag("node_uname_info", "release"),
                 "model": tag("node_cpu_info", "model_name"), "cores": len({l.get("cpu") for l, _ in times}) or None, "procs": None, "load": val("node_load1"),
                 "boot": val("node_boot_time_seconds")}
            total, free = val("node_memory_MemTotal_bytes"), val("node_memory_MemAvailable_bytes")
            size, left = rows("node_filesystem_size_bytes"), rows("node_filesystem_avail_bytes")
            disk = lambda l: "" if l.get("fstype") in FAKE else l.get("mountpoint", "")
            again = bool(val("node_reboot_required"))
            wire = rows("node_network_receive_bytes_total"), rows("node_network_transmit_bytes_total")
            swap, spare = val("node_memory_SwapTotal_bytes"), val("node_memory_SwapFree_bytes")
            state = rows("node_systemd_unit_state")
            failed = [l.get("name", "") for l, v in state if v and l.get("state") == "failed"]
        else:
            raise Motif("parse")
        rest, disks, seen = {disk(l): v for l, v in left if disk(l)}, [], set()
        for l, v in sorted(size, key=lambda r: (len(disk(r[0])), disk(r[0]))):
            n, dev = disk(l), l.get("device") or disk(l)
            if n and v > 0 and n in rest and dev not in seen:       # un même disque monté à plusieurs endroits compte une fois
                seen.add(dev)
                disks.append({"name": n[:100], "used": int(max(0, v - rest[n])), "total": int(v)})
        heat = [v for n in ("node_hwmon_temp_celsius", "node_thermal_zone_temp", "windows_thermalzone_temperature_celsius") for _, v in rows(n) if 0 < v < 130]       # un capteur absent rend n'importe quoi
        cpu, mem, (rx, tx) = self._cpu(times), None if total is None or free is None else int(max(0, total - free)), self._rate(*wire)
        self.hist.append([int(time.time()), cpu, round(mem / total, 4) if mem is not None and total else None, rx, tx])
        self.net = {"kind": kind, **d, "boot": whole(d["boot"]), "cpu": cpu, "maxmem": whole(total), "mem": mem, "disks": disks[:24], "reboot": again, "rx": rx, "tx": tx,
                    "temp": max(heat) if heat else None, "swap": whole(swap - spare) if swap and spare is not None else None, "maxswap": whole(swap) if swap else None,
                    "failed": sorted(n[:100] for n in failed)[:40] if state else None, "hist": list(self.hist)}
