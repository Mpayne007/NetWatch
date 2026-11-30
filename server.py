#!/usr/bin/env python3
"""NetWatch - local network device + telemetry scanner backend.

Stdlib only. Serves an HTML dashboard and a small JSON API.
Run:  python3 server.py   (then open http://localhost:8765)
"""
import http.server
import socketserver
import socket
import threading
import json
import time
import os
import re
import struct
import urllib.request
import urllib.error
import urllib.parse
import concurrent.futures
from http.server import ThreadingHTTPServer

PORT = 8765
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------- helpers ----------
def local_network_info():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    # subnet from /proc/net/route
    iface = "enp69s0"
    subnet = "192.168.1.0/24"
    gateway = "192.168.1.1"
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 8 and parts[1] == "00000000":
                    iface = parts[0]
                    gw_hex = parts[2]
                    gw = socket.inet_ntoa(struct.pack("<I", int(gw_hex, 16)))
                    gateway = gw
    except Exception:
        pass
    # find interface for our ip
    try:
        # read /proc/net/dev for iface names; pick one with our ip via socket? use first non-lo
        pass
    except Exception:
        pass
    # determine subnet mask from route file second entry
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 8 and parts[0] == iface and parts[1] != "00000000":
                    mask_hex = parts[7]
                    mask = socket.inet_ntoa(struct.pack("<I", int(mask_hex, 16)))
                    # compute network
                    ipi = struct.unpack("!I", socket.inet_aton(ip))[0]
                    mi = struct.unpack("!I", socket.inet_aton(mask))[0]
                    net = socket.inet_ntoa(struct.pack("!I", ipi & mi))
                    # prefix
                    prefix = bin(mi).count("1")
                    subnet = f"{net}/{prefix}"
                    break
    except Exception:
        pass
    mac = ""
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            mac = f.read().strip()
    except Exception:
        pass
    hostname = socket.gethostname()
    return {"localIp": ip, "subnet": subnet, "gateway": gateway,
            "iface": iface, "mac": mac, "hostname": hostname}


def arp_table():
    entries = []
    try:
        with open("/proc/net/arp") as f:
            lines = f.readlines()[1:]
    except Exception:
        lines = []
    for line in lines:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip = parts[0]
        mac = parts[3]
        dev = parts[5]
        if mac == "00:00:00:00:00:00":
            continue
        entries.append({"ip": ip, "mac": mac, "device": dev})
    return entries


# ---------- vendor lookup ----------
_vendor_cache = {}
_VENDOR_CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".vendor_cache.json")
try:
    with open(_VENDOR_CACHE_FILE) as f:
        _vendor_cache = json.load(f)
except Exception:
    _vendor_cache = {}

def _save_vendor_cache():
    try:
        with open(_VENDOR_CACHE_FILE, "w") as f:
            json.dump(_vendor_cache, f)
    except Exception:
        pass

EMBEDDED_OUI = {
    "00:50:56": "VMware", "08:00:27": "VirtualBox", "00:0c:29": "VMware",
    "00:1c:42": "Parallels", "52:54:00": "QEMU/KVM",
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google",
    "00:17:88": "Philips Hue", "00:17:ab": "Cisco", "00:00:0c": "Cisco",
    "00:1b:63": "Apple", "00:03:93": "Apple", "00:05:02": "Apple",
    "a4:5e:60": "Apple", "f0:18:98": "Apple", "28:cf:da": "Apple",
    "00:0f:e2": "Dell", "18:03:73": "Dell", "b0:83:fe": "Dell",
    "00:1e:c9": "Dell", "00:21:70": "Dell",
    "00:25:64": "Dell", "14:18:77": "Dell",
    "00:11:32": "Synology", "00:11:32": "Synology",
    "00:08:9b": "QNAP", "24:5e:be": "QNAP",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "d8:3a:dd": "Raspberry Pi",
    "00:0f:54": "Raspberry Pi", "b8:27:eb": "Raspberry Pi",
    "18:fe:34": "Espressif", "24:6f:28": "Espressif", "30:ae:a4": "Espressif",
    "3c:71:bf": "Espressif", "5c:cf:7f": "Espressif", "60:01:94": "Espressif",
    "8c:aa:b5": "Espressif", "94:b9:7e": "Espressif", "a0:20:a6": "Espressif",
    "a4:cf:12": "Espressif", "ac:67:b2": "Espressif", "bc:dd:c2": "Espressif",
    "c4:4f:33": "Espressif", "c8:2b:96": "Espressif", "cc:50:e3": "Espressif",
    "d8:a0:1d": "Espressif", "dc:4f:22": "Espressif", "e0:98:06": "Espressif",
    "e8:68:e7": "Espressif", "ec:fa:bc": "Espressif", "f0:08:d1": "Espressif",
    "24:0a:c4": "Espressif", "84:cc:a8": "Espressif", "84:f3:eb": "Espressif",
    "98:cd:ac": "Espressif", "a4:e5:7c": "Espressif",
    "00:24:e4": "TP-Link", "14:cc:20": "TP-Link", "50:c7:bf": "TP-Link",
    "60:e3:27": "TP-Link", "98:de:d0": "TP-Link", "a0:f3:c1": "TP-Link",
    "b0:be:76": "TP-Link", "c0:25:e9": "TP-Link", "c4:6e:1f": "TP-Link",
    "c8:3a:35": "TP-Link", "e8:48:b8": "TP-Link", "f4:ec:38": "TP-Link",
    "18:d6:c7": "TP-Link", "34:60:f9": "TP-Link", "54:af:97": "TP-Link",
    "64:70:02": "TP-Link", "74:da:88": "TP-Link", "84:16:f9": "TP-Link",
    "94:0c:6d": "TP-Link", "ac:84:c6": "TP-Link", "b4:b0:24": "TP-Link",
    "c4:e9:84": "TP-Link", "d8:0d:17": "TP-Link", "ec:08:6b": "TP-Link",
    "f8:1a:67": "TP-Link", "10:fe:ed": "TP-Link", "30:b5:c2": "TP-Link",
    "00:1f:33": "Netgear", "20:4e:7f": "Netgear", "28:c6:8e": "Netgear",
    "30:46:9a": "Netgear", "44:94:fc": "Netgear", "84:1b:5e": "Netgear",
    "a0:21:b7": "Netgear", "a4:2b:8c": "Netgear", "b0:39:56": "Netgear",
    "c0:3f:0e": "Netgear", "c4:04:15": "Netgear", "e0:46:9a": "Netgear",
    "00:18:39": "Cisco-Linksys", "00:23:69": "Cisco-Linksys",
    "00:14:bf": "Cisco-Linksys", "00:1e:e5": "TP-Link", "00:1d:7e": "Cisco-Linksys",
    "00:25:9c": "Cisco-Linksys", "68:7f:74": "Cisco-Linksys",
    "00:12:17": "Intel", "00:13:02": "Intel", "00:15:00": "Intel",
    "00:16:ea": "Intel", "00:19:d1": "Intel", "00:1b:21": "Intel",
    "00:1c:c0": "Intel", "00:1e:67": "Intel", "00:1f:3b": "Intel",
    "00:21:6a": "Intel", "00:22:fa": "Intel", "00:24:d7": "Intel",
    "00:26:c7": "Intel", "00:27:10": "Intel", "34:e6:d7": "Intel",
    "3c:97:0e": "Intel", "48:5a:b6": "Intel", "5c:51:4f": "Intel",
    "60:6c:66": "Intel", "68:05:ca": "Intel", "7c:7a:91": "Intel",
    "80:86:f2": "Intel", "8c:ec:4b": "Intel", "a0:a3:e2": "Intel",
    "a4:4e:31": "Intel", "ac:fd:ce": "Intel", "b4:b6:76": "Intel",
    "c8:f7:33": "Intel", "e0:94:67": "Intel", "f4:4d:30": "Intel",
    "00:0b:82": "Grandstream", "00:0c:85": "Wyze", "2c:aa:8e": "Wyze",
    "7c:78:b2": "Wyze", "d0:3f:27": "Wyze",
    "00:04:20": "Yamaha", "00:1e:06": "Wemo/Belkin", "08:86:3b": "Wemo/Belkin",
    "94:10:3e": "Wemo/Belkin", "ec:1a:59": "Wemo/Belkin",
    "00:0e:58": "Sonos", "54:2a:1b": "Sonos", "78:28:ca": "Sonos",
    "94:9f:3e": "Sonos", "b8:e9:37": "Sonos", "f0:f6:c1": "Sonos",
    "00:06:25": "HP", "00:0e:7f": "HP", "00:10:83": "HP",
    "00:11:0a": "HP", "00:12:79": "HP", "00:13:21": "HP",
    "00:14:38": "HP", "00:15:60": "HP", "00:16:35": "HP",
    "00:17:a4": "HP", "00:18:71": "HP", "00:19:bb": "HP",
    "00:1a:4b": "HP", "00:1b:78": "HP", "00:1c:c4": "HP",
    "00:1e:0b": "HP", "00:1f:29": "HP", "00:21:5a": "HP",
    "00:22:64": "HP", "00:23:7d": "HP", "00:24:81": "HP",
    "00:25:b3": "HP", "00:26:55": "HP", "28:80:23": "HP",
    "3c:d9:2b": "HP", "84:34:97": "HP", "9c:8e:99": "HP",
    "a0:8c:fd": "HP", "a0:b3:cc": "HP", "a4:5d:34": "HP",
    "b4:b5:2f": "HP", "c4:34:6b": "HP", "c8:cb:b8": "HP",
    "d4:85:64": "HP", "d8:9d:67": "HP", "e0:76:d0": "HP",
    "ec:8e:b5": "HP", "f4:39:09": "HP", "f4:ce:46": "HP",
    "00:1e:c2": "Canon", "00:1e:8f": "Canon",
    "00:00:85": "Canon", "00:19:99": "Epson", "00:26:ab": "Epson",
    "00:1b:a9": "Brother", "00:1e:8f": "Brother", "00:80:77": "Brother",
    "00:1f:1f": "Brother", "00:23:29": "Brother",
    "00:1a:2b": "Ubiquiti", "04:18:d6": "Ubiquiti", "0c:8b:fd": "Ubiquiti",
    "18:e8:29": "Ubiquiti", "24:a4:3c": "Ubiquiti", "44:d9:e7": "Ubiquiti",
    "68:72:51": "Ubiquiti", "74:83:c2": "Ubiquiti", "78:8a:20": "Ubiquiti",
    "80:2a:a8": "Ubiquiti", "9c:05:d6": "Ubiquiti", "ac:8b:a9": "Ubiquiti",
    "b4:fb:e4": "Ubiquiti", "dc:9f:db": "Ubiquiti", "e0:63:da": "Ubiquiti",
    "f0:9f:c2": "Ubiquiti", "f4:92:bf": "Ubiquiti",
    "00:17:c8": "D-Link", "00:1e:58": "D-Link", "00:21:91": "D-Link",
    "00:22:b0": "D-Link", "00:24:01": "D-Link", "00:26:5a": "D-Link",
    "14:d6:4d": "D-Link", "1c:7e:e5": "D-Link", "28:10:7b": "D-Link",
    "c8:be:19": "D-Link", "cc:b2:55": "D-Link", "fc:75:16": "D-Link",
    "00:0e:8e": "Cisco", "00:12:00": "Cisco", "00:13:80": "Cisco",
    "00:14:a9": "Cisco", "00:16:46": "Cisco", "00:17:df": "Cisco",
    "00:19:06": "Cisco", "00:1a:a1": "Cisco", "00:1b:0d": "Cisco",
    "00:1c:58": "Cisco", "00:1d:45": "Cisco", "00:1e:13": "Cisco",
    "00:1f:6c": "Cisco", "00:1f:9e": "Cisco", "00:21:1b": "Cisco",
    "00:21:55": "Cisco", "00:22:55": "Cisco", "00:23:04": "Cisco",
    "00:24:14": "Cisco", "00:24:50": "Cisco", "00:24:97": "Cisco",
    "00:24:f7": "Cisco", "00:25:45": "Cisco", "00:25:84": "Cisco",
    "00:26:0b": "Cisco", "00:26:99": "Cisco", "00:26:ca": "Cisco",
    "00:27:0d": "Cisco", "50:3d:e5": "Cisco", "64:d9:89": "Cisco",
    "70:6e:6d": "Cisco", "84:b8:02": "Cisco", "c8:4c:75": "Cisco",
    "d0:c7:89": "Cisco", "e8:40:40": "Cisco",
    "00:1a:a0": "Samsung", "00:15:99": "Samsung", "00:12:fb": "Samsung",
    "00:16:32": "Samsung", "00:17:c9": "Samsung", "00:18:af": "Samsung",
    "00:1b:98": "Samsung", "00:1d:f6": "Samsung", "00:21:19": "Samsung",
    "00:23:39": "Samsung", "00:24:54": "Samsung", "00:24:90": "Samsung",
    "00:25:38": "Samsung", "00:26:37": "Samsung", "34:23:ba": "Samsung",
    "5c:0a:5b": "Samsung", "78:1f:db": "Samsung", "84:c0:ef": "Samsung",
    "94:35:0a": "Samsung", "a0:21:95": "Samsung", "a8:7e:ea": "Samsung",
    "ac:5f:3e": "Samsung", "b4:79:a7": "Samsung", "c0:97:27": "Samsung",
    "c4:73:1e": "Samsung", "cc:07:ab": "Samsung", "d0:df:c7": "Samsung",
    "e4:7c:f9": "Samsung", "f4:7b:5e": "Samsung", "f8:04:2e": "Samsung",
    "00:1a:79": "Amazon", "00:fc:8b": "Amazon", "18:74:2e": "Amazon",
    "34:d2:70": "Amazon", "40:b4:cd": "Amazon", "44:65:0d": "Amazon",
    "50:dc:e7": "Amazon", "68:37:e9": "Amazon", "6c:56:97": "Amazon",
    "74:75:48": "Amazon", "74:c2:46": "Amazon", "84:d6:d0": "Amazon",
    "ac:63:be": "Amazon", "b4:7c:9c": "Amazon", "f0:27:27": "Amazon",
    "fc:65:de": "Amazon", "10:ce:a9": "Amazon", "00:bb:3a": "Amazon",
    "00:17:ab": "Roku", "00:0d:4b": "Roku", "10:59:32": "Roku",
    "b0:a7:37": "Roku", "d8:31:34": "Roku", "dc:3a:5e": "Roku",
    "00:04:4b": "Roku", "08:05:81": "Roku", "b8:3e:59": "Roku",
    "00:1e:52": "Sonos", "00:0e:58": "Sonos",
    "00:0c:e6": "Humax", "00:16:d4": "Asus", "00:1b:fc": "Asus",
    "00:1e:8c": "Asus", "00:22:15": "Asus", "00:23:54": "Asus",
    "00:24:8c": "Asus", "00:26:18": "Asus", "08:60:6e": "Asus",
    "10:c3:7b": "Asus", "14:dd:a9": "Asus", "1c:87:2c": "Asus",
    "24:0a:64": "Asus", "2c:4d:54": "Asus", "30:5a:3a": "Asus",
    "38:d5:47": "Asus", "50:46:5d": "Asus", "54:a0:50": "Asus",
    "60:45:cb": "Asus", "74:d0:2b": "Asus", "78:24:af": "Asus",
    "88:d7:f6": "Asus", "90:e6:ba": "Asus", "ac:9e:17": "Asus",
    "bc:ee:7b": "Asus", "d0:17:c2": "Asus", "f8:32:e4": "Asus",
    "00:13:10": "Buffalo", "00:16:01": "Buffalo", "00:1d:73": "Buffalo",
    "00:24:a5": "Buffalo", "00:10:c6": "Buffalo",
    "00:08:ca": "TRENDnet", "00:14:d1": "TRENDnet",
    "00:0f:b5": "Netgear", "00:09:5b": "Netgear",
    "00:18:4d": "Netgear", "00:1e:2a": "Netgear", "00:1f:33": "Netgear",
    "00:22:3f": "Netgear", "00:24:b2": "Netgear", "00:26:f2": "Netgear",
    "00:8e:f2": "Netgear", "20:0d:b0": "Netgear", "28:80:88": "Netgear",
    "30:46:9a": "Netgear", "44:94:fc": "Netgear", "84:1b:5e": "Netgear",
    "a0:21:b7": "Netgear", "a4:2b:8c": "Netgear", "b0:39:56": "Netgear",
    "c0:3f:0e": "Netgear", "c4:04:15": "Netgear", "e0:46:9a": "Netgear",
    "00:10:18": "Broadcom", "00:1b:e9": "Wyze", "00:14:85": "Wemo/Belkin",
    "0c:47:c9": "Wemo/Belkin", "94:10:3e": "Wemo/Belkin", "ec:1a:59": "Wemo/Belkin",
    "00:11:22": "Cognex", "00:04:a3": "Microchip", "00:04:a4": "Microchip",
    "00:1e:c0": "Microchip", "00:22:ee": "Microchip",
    "74:da:ea": "Microchip", "90:97:d5": "Microchip",
    "c8:5e:a9": "Intel", "8c:49:62": "Roku", "74:24:9f": "TIBRO",
    "8c:ea:48": "Samsung", "10:59:32": "Roku", "8c:62:80": "Intel",
    "66:9c:77": "Locally administered (randomized MAC)",
}

def vendor_for_mac(mac):
    if not mac:
        return "Unknown"
    mac = mac.strip()
    key = mac.lower()[:8]
    if key in _vendor_cache:
        return _vendor_cache[key]
    prefix = key.upper()
    if prefix in EMBEDDED_OUI:
        v = EMBEDDED_OUI[prefix]
        _vendor_cache[key] = v
        _save_vendor_cache()
        return v
    # try API with retry
    for attempt in range(2):
        try:
            req = urllib.request.Request(f"https://api.macvendors.com/{mac}",
                                         headers={"User-Agent": "NetWatch/1.0"})
            with urllib.request.urlopen(req, timeout=5) as r:
                v = r.read().decode("utf-8", "replace").strip()
                if v and "Not Found" not in v and "errors" not in v.lower() and "detail" not in v.lower():
                    _vendor_cache[key] = v
                    _save_vendor_cache()
                    return v
                if "Locally Administered" in v or "locally administered" in v.lower():
                    _vendor_cache[key] = "Locally administered (randomized MAC)"
                    _save_vendor_cache()
                    return _vendor_cache[key]
        except Exception:
            time.sleep(0.6)
    # fallback: try macvendors.com alternative? none. Unknown.
    _vendor_cache[key] = "Unknown"
    _save_vendor_cache()
    return "Unknown"


# ---------- port scan ----------
COMMON_PORTS = [
    (22, "SSH"), (23, "Telnet"), (53, "DNS"), (80, "HTTP"),
    (110, "POP3"), (135, "RPC"), (139, "NetBIOS"), (143, "IMAP"),
    (443, "HTTPS"), (445, "SMB"), (515, "LPD"), (548, "AFP"),
    (554, "RTSP"), (631, "IPP"), (993, "IMAPS"), (995, "POP3S"),
    (1433, "MSSQL"), (1883, "MQTT"), (3306, "MySQL"), (3389, "RDP"),
    (5000, "UPnP/HTTP"), (5357, "WSD"), (5432, "Postgres"),
    (5683, "CoAP"), (5900, "VNC"), (62078, "iPhoneSync"),
    (8000, "HTTP-Alt"), (8008, "HTTP-Alt"), (8009, "Cast"),
    (8080, "HTTP-Alt"), (8081, "HTTP-Alt"), (8443, "HTTPS-Alt"),
    (8883, "MQTT-TLS"), (9100, "JetDirect"), (9000, "Sonos/HTTP"),
    (10000, "Webmin"), (49152, "UPnP"), (49153, "UPnP"),
]

SWEEP_PORTS = [80, 443, 22, 8080, 554, 9100, 631, 5357, 1883, 445, 62078]

def tcp_connect(ip, port, timeout=0.4):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        # ConnectionRefused means host alive but port closed; still "alive"
        # We'll distinguish: refused => alive; timeout => unknown
        return None  # unknown
    except Exception:
        return None

# We need to know alive. A refused connection proves alive. Timeout proves nothing.
def probe_port(ip, port, timeout=0.4):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        return "open"
    except ConnectionRefusedError:
        return "closed"  # host alive
    except (socket.timeout, TimeoutError):
        return "timeout"
    except OSError as e:
        # EHOSTUNREACH / ENETUNREACH
        if e.errno in (113, 101, 100, 65, 51):
            return "down"
        return "closed"
    except Exception:
        return "timeout"
    finally:
        try:
            s.close()
        except Exception:
            pass

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

def http_probe(ip, port, path, timeout=2.0):
    url = f"http://{ip}:{port}{path}"
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "NetWatch/1.0",
            "Accept": "*/*",
        })
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(4096)
            ctype = r.headers.get("Content-Type", "")
            status = r.status
            text = data.decode("utf-8", "replace")
            title = None
            m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
            if m:
                title = m.group(1).strip()[:120]
            return {"path": path, "status": status, "contentType": ctype,
                    "size": len(data), "title": title,
                    "snippet": text[:300].replace("\n", " ").strip()}
    except urllib.error.HTTPError as e:
        try:
            data = e.read(2048)
            text = data.decode("utf-8", "replace")
        except Exception:
            text = ""
        title = None
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        if m:
            title = m.group(1).strip()[:120]
        return {"path": path, "status": e.code, "contentType": e.headers.get("Content-Type", ""),
                "size": len(text), "title": title, "snippet": text[:300].replace("\n", " ").strip()}
    except Exception as e:
        return {"path": path, "status": None, "error": str(e)[:80]}

def banner_grab(ip, port, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        # send a generic probe
        if port in (80, 8000, 8080, 8081, 8008, 5000, 9000):
            s.sendall(b"GET / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\nUser-Agent: NetWatch\r\n\r\n")
        elif port in (443, 8443):
            return {"banner": "TLS (not probed in plaintext)"}
        time.sleep(0.3)
        data = s.recv(512)
        txt = data.decode("utf-8", "replace")
        return {"banner": txt[:400].replace("\n", " ").strip()}
    except Exception as e:
        return {"banner": None, "error": str(e)[:60]}
    finally:
        try:
            s.close()
        except Exception:
            pass

# ---------- SSDP ----------
def ssdp_discover(timeout=3.0):
    results = []
    seen = set()
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    except Exception:
        pass
    sock.settimeout(0.5)
    try:
        sock.sendto(msg, ("239.255.255.250", 1900))
    except Exception:
        return results
    end = time.time() + timeout
    while time.time() < end:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except Exception:
            break
        text = data.decode("utf-8", "replace")
        key = addr[0]
        if key in seen:
            # merge locations
            pass
        seen.add(key)
        info = {"ip": addr[0], "port": addr[1], "raw": text[:1500]}
        # parse headers
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                k = k.strip().upper()
                v = v.strip()
                if k in ("SERVER", "LOCATION", "ST", "USN", "CACHE-CONTROL"):
                    info[k.lower()] = v
        results.append(info)
    sock.close()
    # de-dupe by ip+location
    uniq = {}
    for r in results:
        key = (r["ip"], r.get("location"))
        uniq[key] = r
    return list(uniq.values())


# ---------- mDNS ----------
def mdns_discover(timeout=3.0):
    results = []
    seen = set()
    # query for _services._dns-sd._udp.local
    # Build a simple DNS query packet
    def build_query(name):
        # header: id=0, flags=0x0000, qd=1
        header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
        qname = b""
        for part in name.split("."):
            qname += bytes([len(part)]) + part.encode()
        qname += b"\x00"
        qtype = struct.pack("!HH", 12, 1)  # PTR, IN
        return header + qname + qtype

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    except Exception:
        pass
    sock.settimeout(0.5)
    try:
        sock.bind(("", 5353))
    except Exception:
        pass
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                        socket.inet_aton("224.0.0.251") + socket.inet_aton("0.0.0.0"))
    except Exception:
        pass
    try:
        q = build_query("_services._dns-sd._udp.local")
        sock.sendto(q, ("224.0.0.251", 5353))
    except Exception:
        pass
    end = time.time() + timeout
    while time.time() < end:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except Exception:
            break
        # parse names crudely: extract readable labels
        text = ""
        for b in data:
            if 32 <= b < 127:
                text += chr(b)
            else:
                text += " "
        # find ip addresses in payload
        ips = re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
        key = addr[0]
        if key not in seen:
            seen.add(key)
            results.append({"ip": addr[0], "info": text[:300].strip()})
    sock.close()
    return results


# ---------- scan state ----------
scans = {}
scan_lock = threading.Lock()

def new_scan():
    sid = f"scan_{int(time.time()*1000)}"
    with scan_lock:
        scans[sid] = {"id": sid, "running": True, "phase": "init",
                      "scanned": 0, "total": 0, "found": [],
                      "progress": 0, "started": time.time(), "finished": None,
                      "ssdp": [], "mdns": [], "arp": []}
    return sid

COMMON_TELEMETRY_PATHS = [
    "/", "/index.html", "/status", "/info", "/health", "/metrics",
    "/telemetry", "/data", "/sensor", "/sensors", "/device", "/config",
    "/system", "/json", "/api", "/api/status", "/api/info", "/api/v1/status",
    "/api/v1/info", "/api/v1/data", "/api/telemetry", "/api/metrics",
    "/api/device", "/api/config", "/api/system", "/api/health",
    "/shelly", "/cm?cmnd=Status%200", "/st", "/cgi-bin/luci",
]

def classify_device(d):
    ports = set(d.get("openPorts") or [])
    vendor = (d.get("vendor") or "").lower()
    title = ""
    for t in (d.get("telemetry") or []) + (d.get("http") or []):
        if t.get("title"):
            title = t["title"].lower()
            break
    text = " ".join([vendor, title, str(d.get("hostname") or "")]).lower()
    if any(k in text for k in ["starlink", "router", "gateway", "tplink", "tp-link", "netgear", "asus", "ubiquiti", "cisco", "d-link", "linksys"]):
        return "Router/Gateway"
    if 9100 in ports or 631 in ports or 515 in ports:
        return "Printer"
    if 554 in ports or 8000 in ports or 8554 in ports:
        return "Camera/Media"
    if 8009 in ports:
        return "Chromecast/Smart Display"
    if 1883 in ports or 8883 in ports or 5683 in ports:
        return "IoT (MQTT/CoAP)"
    if 3389 in ports or 5900 in ports or 22 in ports:
        return "Computer/Server"
    if 445 in ports or 139 in ports or 135 in ports:
        return "Windows PC"
    if "samsung" in vendor or "apple" in vendor or "roku" in vendor or "amazon" in vendor:
        return "Media/Smart Device"
    if "espressif" in vendor or "raspberry" in vendor:
        return "IoT/Maker"
    if not ports:
        return "Unknown/Idle"
    return "Network Device"

def deep_scan_host(ip):
    """Port scan + banners + HTTP telemetry probe. Returns dict."""
    result = {"ip": ip, "hostname": None, "vendor": None, "mac": None,
              "openPorts": [], "closedPorts": [], "banners": {},
              "http": [], "telemetry": [], "alive": False, "deviceType": None}
    # mac/vendor from arp
    for e in arp_table():
        if e["ip"] == ip:
            result["mac"] = e["mac"]
            result["vendor"] = vendor_for_mac(e["mac"])
            result["alive"] = True
            break
    result["hostname"] = reverse_dns(ip)
    # port scan
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futs = {ex.submit(probe_port, ip, p, 0.5): p for p, _ in COMMON_PORTS}
        for f in concurrent.futures.as_completed(futs):
            port = futs[f]
            st = f.result()
            if st == "open":
                open_ports.append(port)
                result["alive"] = True
            elif st == "closed":
                result["alive"] = True
    result["openPorts"] = sorted(open_ports)
    # banner grab on open ports (limited)
    for port in open_ports[:12]:
        name = next((n for p, n in COMMON_PORTS if p == port), str(port))
        if port in (80, 8000, 8080, 8081, 8008, 5000, 9000, 8009, 631, 5357, 443, 8443):
            for path in ["/", "/status", "/info", "/api", "/metrics", "/telemetry"]:
                r = http_probe(ip, port, path, timeout=2.0)
                if r.get("status") is not None:
                    r["port"] = port
                    result["http"].append(r)
        else:
            b = banner_grab(ip, port, timeout=1.5)
            b["port"] = port
            b["service"] = name
            result["banners"][port] = b
    # Telemetry: probe extended paths on first open HTTP port
    http_ports = [p for p in open_ports if p in (80, 8000, 8080, 8081, 8008, 5000, 9000, 8009, 631, 5357, 443, 8443)]
    if http_ports:
        port = http_ports[0]
        scheme = "https" if port in (443, 8443) else "http"
        root_sig = None
        for path in COMMON_TELEMETRY_PATHS:
            if scheme == "https":
                continue
            r = http_probe(ip, port, path, timeout=1.5)
            if r.get("status") is not None and r.get("status") != 404:
                r["port"] = port
                # signature for dedup
                sig = (r.get("status"), (r.get("title") or ""), (r.get("snippet") or "")[:120])
                if root_sig is None and path == "/":
                    root_sig = sig
                # skip if identical to root response (SPA fallback)
                if root_sig is not None and path != "/" and sig == root_sig:
                    continue
                result["telemetry"].append(r)
    # de-dupe telemetry by path
    seenp = set()
    uniq = []
    for t in result["telemetry"]:
        if t["path"] in seenp:
            continue
        seenp.add(t["path"])
        uniq.append(t)
    result["telemetry"] = uniq
    if not result["vendor"]:
        result["vendor"] = "Unknown"
    result["deviceType"] = classify_device(result)
    return result

def run_scan(sid):
    sc = scans[sid]
    info = local_network_info()
    # parse subnet
    net, prefix = info["subnet"].split("/")
    prefix = int(prefix)
    # compute host range
    ipi = struct.unpack("!I", socket.inet_aton(net))[0]
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    network = ipi & mask
    hosts = []
    for i in range(1, (1 << (32 - prefix)) - 1):
        hosts.append(socket.inet_ntoa(struct.pack("!I", network + i)))
    # limit to /24 max 254
    sc["total"] = len(hosts)
    sc["phase"] = "arp"
    sc["arp"] = arp_table()
    def enrich(e):
        e["vendor"] = vendor_for_mac(e["mac"])
        e["hostname"] = reverse_dns(e["ip"])
        return e
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        sc["arp"] = list(ex.map(enrich, sc["arp"]))
    sc["phase"] = "ssdp"
    try:
        sc["ssdp"] = ssdp_discover(2.5)
    except Exception as e:
        sc["ssdp"] = []
    sc["phase"] = "mdns"
    try:
        sc["mdns"] = mdns_discover(2.5)
    except Exception:
        sc["mdns"] = []
    sc["phase"] = "sweep"
    # TCP sweep
    alive = set()
    def sweep_one(ip):
        for port in SWEEP_PORTS:
            st = probe_port(ip, port, timeout=0.35)
            if st in ("open", "closed"):
                return ip, True
        # also consider arp presence
        return ip, False
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as ex:
        futs = {ex.submit(sweep_one, ip): ip for ip in hosts}
        done = 0
        for f in concurrent.futures.as_completed(futs):
            ip, isalive = f.result()
            done += 1
            sc["scanned"] = done
            sc["progress"] = int(done / len(hosts) * 100)
            if isalive:
                alive.add(ip)
    # also include arp entries
    for e in sc["arp"]:
        alive.add(e["ip"])
    # deep scan each alive host
    sc["phase"] = "deep"
    sc["total"] = len(alive)
    sc["scanned"] = 0
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(deep_scan_host, ip): ip for ip in sorted(alive)}
        done = 0
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            results.append(r)
            done += 1
            sc["scanned"] = done
            sc["found"] = sorted(results, key=lambda x: socket.inet_aton(x["ip"]))
            sc["progress"] = int(done / len(alive) * 100) if alive else 100
    sc["found"] = sorted(results, key=lambda x: socket.inet_aton(x["ip"]))
    sc["phase"] = "done"
    sc["running"] = False
    sc["finished"] = time.time()


# ---------- HTTP handler ----------
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=BASE_DIR, **kw)

    def do_GET(self):
        import urllib.parse as up
        parsed = up.urlsplit(self.path)
        path = parsed.path
        qs = up.parse_qs(parsed.query)
        if path == "/api/network":
            self._json(local_network_info())
            return
        if path == "/api/arp":
            entries = arp_table()
            for e in entries:
                e["vendor"] = vendor_for_mac(e["mac"])
                e["hostname"] = reverse_dns(e["ip"])
            self._json({"entries": entries})
            return
        if path == "/api/ssdp":
            self._json({"devices": ssdp_discover(2.0)})
            return
        if path == "/api/mdns":
            self._json({"devices": mdns_discover(2.0)})
            return
        if path == "/api/interfaces":
            self._json({"interfaces": read_interfaces()})
            return
        if path == "/api/scan/start":
            sid = new_scan()
            threading.Thread(target=run_scan, args=(sid,), daemon=True).start()
            self._json({"scanId": sid})
            return
        if path == "/api/scan/progress":
            sid = qs.get("scanId", [None])[0]
            sc = scans.get(sid)
            if not sc:
                self._json({"error": "not found"}, 404)
                return
            self._json({
                "scanId": sid,
                "running": sc["running"],
                "phase": sc["phase"],
                "scanned": sc["scanned"],
                "total": sc["total"],
                "progress": sc["progress"],
                "foundCount": len(sc["found"]),
                "ssdpCount": len(sc["ssdp"]),
                "mdnsCount": len(sc["mdns"]),
                "arpCount": len(sc["arp"]),
                "elapsed": round(time.time() - sc["started"], 1),
            })
            return
        if path == "/api/scan/results":
            sid = qs.get("scanId", [None])[0]
            sc = scans.get(sid)
            if not sc:
                self._json({"error": "not found"}, 404)
                return
            self._json({
                "scanId": sid,
                "running": sc["running"],
                "phase": sc["phase"],
                "found": sc["found"],
                "ssdp": sc["ssdp"],
                "mdns": sc["mdns"],
                "arp": sc["arp"],
                "elapsed": round((sc["finished"] or time.time()) - sc["started"], 1),
            })
            return
        if path == "/api/host":
            ip = qs.get("ip", [None])[0]
            if not ip:
                self._json({"error": "ip required"}, 400)
                return
            self._json(deep_scan_host(ip))
            return
        if path == "/api/telemetry":
            ip = qs.get("ip", [None])[0]
            port = int(qs.get("port", ["80"])[0])
            out = []
            for pathp in COMMON_TELEMETRY_PATHS:
                r = http_probe(ip, port, pathp, timeout=2.0)
                if r.get("status") is not None:
                    r["port"] = port
                    out.append(r)
            self._json({"ip": ip, "port": port, "probes": out})
            return
        if path == "/api/vendor":
            mac = qs.get("mac", [""])[0]
            self._json({"vendor": vendor_for_mac(mac)})
            return
        # static files
        super().do_GET()

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/api/scan/start":
            sid = new_scan()
            threading.Thread(target=run_scan, args=(sid,), daemon=True).start()
            self._json({"scanId": sid})
            return
        self.send_error(404)

    def _json(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass

def read_interfaces():
    out = []
    try:
        with open("/proc/net/dev") as f:
            lines = f.readlines()[2:]
        for line in lines:
            parts = line.split()
            if len(parts) < 17:
                continue
            name = parts[0].rstrip(":")
            rx_bytes = int(parts[1]); rx_packets = int(parts[2])
            tx_bytes = int(parts[9]); tx_packets = int(parts[10])
            out.append({"name": name, "rxBytes": rx_bytes, "rxPackets": rx_packets,
                        "txBytes": tx_bytes, "txPackets": tx_packets})
    except Exception:
        pass
    return out

def main():
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"NetWatch running at http://localhost:{PORT}")
    print(f"Local IP: {local_network_info()['localIp']}  Subnet: {local_network_info()['subnet']}")
    try:
        import webbrowser
        webbrowser.open(f"http://localhost:{PORT}")
    except Exception:
        pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
