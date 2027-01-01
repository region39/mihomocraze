#!/usr/bin/env python3
"""mihomo-panel — LAN-only web console for Mihomo WG/AmneziaWG tunnels & routing rules.

Runs as unprivileged user `mihomo` (no root, no sudo).
Never returns private keys or preshared keys to clients.
"""
from __future__ import annotations

import hmac
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
BASE = Path("/etc/mihomo")
PANEL_DIR = BASE / "panel"
RULES_DIR = BASE / "rules"
TUNNELS_FILE = PANEL_DIR / "tunnels.json"
GROUPS_FILE = PANEL_DIR / "groups.json"
PINGS_FILE = PANEL_DIR / "pings.json"
CLIENTS_FILE = PANEL_DIR / "clients.json"
DHCP_RES_FILE = PANEL_DIR / "dhcp-reservations.json"
DEVICE_NAMES_FILE = PANEL_DIR / "device-names.json"
DEVICE_HINTS_FILE = PANEL_DIR / "device-hints.json"
DHCP_STATUS_FILE = PANEL_DIR / "dhcp-sync-status.json"
DHCP_FP_FILE = Path("/var/lib/mihomo/dhcp-fingerprints.json")
OUI_HWDB_FILE = Path("/usr/lib/udev/hwdb.d/20-OUI.hwdb")
DNSMASQ_LEASES_FILE = Path("/var/lib/misc/dnsmasq.leases")
SWITCH_SNMP_HOST = os.environ.get("MC_SWITCH_SNMP_HOST", "").strip()
SWITCH_SNMP_COMM = os.environ.get("MC_SWITCH_SNMP_COMM", "public").strip()
MIROUTER_MAC = os.environ.get("MC_AP_MAC", "").strip().lower()
AP_PORT_NAME = os.environ.get("MC_AP_PORT", "").strip()
SNMP_CACHE: dict = {"ts": 0.0, "fdb": {}, "ifnames": {}, "bp": {}, "if_ts": 0.0}
SNMP_LOCK = threading.Lock()
OUI_CACHE: dict[str, str] | None = None
OUI_LOCK = threading.Lock()
HINTS_LOCK = threading.Lock()
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
def _detect_iface_ipv4(iface: str, fallback: str = "") -> str:
    if not iface:
        return fallback
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            capture_output=True, text=True, timeout=2,
        )
        for line in out.stdout.splitlines():
            parts = line.split()
            if "inet" in parts:
                return parts[parts.index("inet") + 1].split("/", 1)[0]
    except Exception:
        pass
    return fallback


GATEWAY_NAME = os.environ.get("MC_GATEWAY_NAME", "").strip() or socket.gethostname() or "gateway"
LAN_IFACE = os.environ.get("MC_LAN_IFACE", "enp1s0").strip()
LAN_NET_1 = ipaddress.IPv4Network(os.environ.get("MC_LAN_SUBNET", "192.168.1.0/24").strip())
_EXTRA_LAN_NET_S = os.environ.get("MC_EXTRA_LAN_NET", "").strip()
EXTRA_LAN_NET = ipaddress.IPv4Network(_EXTRA_LAN_NET_S) if _EXTRA_LAN_NET_S else None
EXTRA_LAN_IFACE = os.environ.get("MC_EXTRA_LAN_IFACE", "").strip()
EXTRA_LAN_LABEL = os.environ.get("MC_EXTRA_LAN_LABEL", "VLAN").strip()
EXTRA_DHCP_LABEL = os.environ.get("MC_EXTRA_DHCP_LABEL", "внешний DHCP").strip()
WG_IFACE = os.environ.get("MC_WG_IFACE", "wg0").strip()
WG_NET = ipaddress.IPv4Network(os.environ.get("MC_WG_SUBNET", "192.168.8.0/24").strip())
PROTECTED_MAC = os.environ.get("MC_PROTECTED_MAC", "").strip().lower()
PROTECTED_IP = os.environ.get("MC_GATEWAY_IP", "").strip() or _detect_iface_ipv4(LAN_IFACE, "192.168.1.1")
GATEWAY_PORT_LABEL = os.environ.get("MC_GATEWAY_PORT", "").strip()
SWITCH_LABEL = os.environ.get("MC_SWITCH_LABEL", "Свитч").strip()
AP_LABEL = os.environ.get("MC_AP_LABEL", "AP").strip()
DHCP_POOL_LABEL = os.environ.get("MC_DHCP_POOL_LABEL", "").strip()
_ROUTE_LABELS: dict[str, str] = {}
for _item in os.environ.get("MC_ROUTE_LABELS", "").split(";"):
    if "=" in _item:
        _k, _v = _item.split("=", 1)
        if _k.strip() and _v.strip():
            _ROUTE_LABELS[_k.strip()] = _v.strip()

CONFIG_FILE = BASE / "config.yaml"
CONFIG_PREV = BASE / "config.yaml.prev"
CONFIG_NEW = BASE / "config.yaml.new"
SECRET_FILE = BASE / "api.secret"
REAL_PROXIES_SEED = BASE / "confs" / "real-proxies.yaml"
UI_HTML = Path("/opt/mihomo-panel/index.html")
MIHOMO_BIN = "/usr/local/bin/mihomo"
MIHOMO_API = "http://127.0.0.1:9090"
WAN_HELPER_SOCKET = Path(os.environ.get("MC_WAN_HELPER_SOCKET", "/var/lib/mihomo/wan-helper.sock"))

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = int(os.environ.get("MC_PANEL_PORT", "9091") or "9091")
COOKIE_NAME = "mihomocraze_token"

# Local-networks passwordless access (all RFC1918 + loopback; matches nftables local input rule)
LAN_NO_AUTH = True
LAN_NO_AUTH_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
ALLOWED_ORIGINS = {
    "http://127.0.0.1:9090",
    f"http://127.0.0.1:{LISTEN_PORT}",
    "http://localhost:9090",
    f"http://localhost:{LISTEN_PORT}",
}
if PROTECTED_IP:
    ALLOWED_ORIGINS.add(f"http://{PROTECTED_IP}:9090")
    ALLOWED_ORIGINS.add(f"http://{PROTECTED_IP}:{LISTEN_PORT}")
for _extra_origin in os.environ.get("MC_CORS_ORIGINS", "").split(","):
    if _extra_origin.strip():
        ALLOWED_ORIGINS.add(_extra_origin.strip().rstrip("/"))


def _ip_in_net(ip_s: str, net: ipaddress.IPv4Network | None) -> bool:
    if not ip_s or "/" in ip_s or net is None:
        return False
    try:
        return ipaddress.IPv4Address(ip_s) in net
    except ValueError:
        return False


def _gateway_slug() -> str:
    s = re.sub(r"[^a-z0-9_-]+", "-", GATEWAY_NAME.lower()).strip("-")
    return s or "gateway"

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_ .-]{0,47}$")
RULE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
APPLY_LOCK = threading.Lock()
PING_LOCK = threading.Lock()


def load_pings() -> dict:
    if not PINGS_FILE.is_file():
        return {}
    try:
        data = json.loads(PINGS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_pings(pings: dict) -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_json(PINGS_FILE, pings, 0o644)


def load_clients() -> list[dict]:
    if not CLIENTS_FILE.is_file():
        return []
    try:
        data = json.loads(CLIENTS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_clients(clients: list[dict]) -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_json(CLIENTS_FILE, clients, 0o644)


def normalize_client_ip(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        raise ValueError("Укажи IP-адрес или подсеть (например, 192.168.1.50 или 192.168.1.0/24)")
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            if not isinstance(net, ipaddress.IPv4Network):
                raise ValueError("Поддерживается только IPv4")
            return str(net.network_address) if net.prefixlen == 32 else str(net)
        addr = ipaddress.ip_address(s)
        if not isinstance(addr, ipaddress.IPv4Address):
            raise ValueError("Поддерживается только IPv4")
        return str(addr)
    except ValueError as e:
        raise ValueError(f"Некорректный IP/подсеть: {s!r} ({e})")


def client_cidr(ip_s: str) -> str:
    return ip_s if "/" in ip_s else f"{ip_s}/32"


def find_client_for_ip(src_ip: str, clients: list[dict]) -> dict | None:
    if not src_ip:
        return None
    for c in clients:
        if c.get("ip") == src_ip:
            return c
    try:
        addr = ipaddress.ip_address(src_ip)
    except ValueError:
        return None
    best = None
    best_prefix = -1
    for c in clients:
        cip = c.get("ip") or ""
        if "/" not in cip:
            continue
        try:
            net = ipaddress.ip_network(cip, strict=False)
            if addr in net and net.prefixlen > best_prefix:
                best = c
                best_prefix = net.prefixlen
        except ValueError:
            continue
    return best


def sanitize_slug(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip()).strip("-_")
    return s[:48]

STANDBY_SEED = {"IsraelTelAvivS3", "NetherlandsAmsterdamH15"}

DEFAULT_GROUPS = [
    {"id": "direct-rf", "name": "Прямой-РФ (DIRECT)", "mode": "direct", "strict": False, "rules": ["domain-list5"], "tunnels": []},
    {"id": "strict-gemini", "name": "STRICT-GEMINI (Без отката)", "mode": "urltest", "strict": True, "rules": ["ai-gemini", "ai-gemini-extra"], "tunnels": []},
    {"id": "ai-claude-openai", "name": "AI-Claude-OpenAI", "mode": "fallback", "strict": True, "rules": ["domain-list1", "domain-list7"], "tunnels": []},
    {"id": "instagram-eu", "name": "Instagram-EU", "mode": "fallback", "strict": False, "rules": ["domain-list0"], "tunnels": []},
    {"id": "sketchup-chrome", "name": "SketchUp-Chrome", "mode": "fallback", "strict": False, "rules": ["sketchup", "fromchrome"], "tunnels": []},
    {"id": "auto-wg", "name": "AUTO-WG (Баланс + здоровье)", "mode": "balance", "strict": False, "rules": ["domain-list3"], "tunnels": []},
    {"id": "telegram-otherai", "name": "Telegram-OtherAI", "mode": "fallback", "strict": False, "rules": ["domain-list4", "otherai"], "tunnels": []},
    {"id": "youtube-tiktok", "name": "YouTube-TikTok", "mode": "balance", "strict": False, "rules": ["video-yt", "domain-list11"], "tunnels": []},
    {"id": "zapret2", "name": "ZAPRET2 (DPI-обход)", "mode": "zapret", "strict": False, "rules": [], "tunnels": []},
]


def read_secret() -> str:
    return SECRET_FILE.read_text(encoding="utf-8").strip()


def mihomo_api(method: str, path: str, body: dict | None = None, timeout: int = 10) -> tuple[int, dict | str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {read_secret()}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{MIHOMO_API}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            if not raw:
                return r.status, {}
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw
    except Exception as e:
        return 0, f"{type(e).__name__}: {e}"


def atomic_write_json(path: Path, obj, mode: int = 0o600) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def parse_wg_conf(text: str, default_name: str = "") -> dict:
    """Parse standard WireGuard or AmneziaWG .conf text."""
    data: dict[str, str] = {}
    section = None
    for raw in (text or "").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#") or ln.startswith(";"):
            continue
        if ln.startswith("[") and ln.endswith("]"):
            section = ln[1:-1].strip().lower()
            continue
        if "=" in ln and section:
            k, v = ln.split("=", 1)
            data[f"{section}.{k.strip().lower()}"] = v.strip()

    priv = data.get("interface.privatekey", "")
    pub = data.get("peer.publickey", "")
    ep = data.get("peer.endpoint", "")
    addr = data.get("interface.address", "")
    missing = []
    if not priv:
        missing.append("PrivateKey")
    if not pub:
        missing.append("PublicKey")
    if not ep or ":" not in ep:
        missing.append("Endpoint (host:port)")
    if not addr:
        missing.append("Address")
    if missing:
        raise ValueError("В .conf не хватает полей: " + ", ".join(missing))

    host, port_str = ep.rsplit(":", 1)
    host = host.strip().strip("[]")
    try:
        port = int(port_str.strip())
    except ValueError:
        raise ValueError(f"Некорректный порт в Endpoint: {port_str!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Порт вне диапазона 1..65535: {port}")

    ip4 = ""
    for a in addr.split(","):
        a = a.strip()
        if "." in a:
            ip4 = a.split("/")[0].strip()
            break
    if not ip4:
        raise ValueError("Не найден IPv4-адрес в [Interface] Address")

    try:
        mtu = int((data.get("interface.mtu") or "1324").strip())
    except ValueError:
        mtu = 1324
    mtu = max(1200, min(1420, mtu))

    awg: dict[str, int | str] = {}
    for k in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"):
        v = data.get(f"interface.{k}", "").strip()
        if v:
            if k in ("h1", "h2", "h3", "h4") and "-" in v:
                awg[k] = v
            elif k in ("i1", "i2", "i3", "i4", "i5"):
                awg[k] = v
            else:
                try:
                    awg[k] = int(v)
                except ValueError:
                    awg[k] = v
    if awg and (
        any(k in awg for k in ("s3", "s4", "i1", "i2", "i3", "i4", "i5"))
        or any(isinstance(awg.get(k), str) and "-" in awg.get(k, "") for k in ("h1", "h2", "h3", "h4"))
    ):
        awg["version"] = 2

    name = (default_name or "").strip()
    if not name:
        name = f"wg-{host.replace('.', '-')}-{port}"
    name = re.sub(r"[^A-Za-z0-9_ .-]", "-", name).strip()[:48]
    if not NAME_RE.match(name):
        raise ValueError("Имя туннеля: 1–48 символов (латиница, цифры, _, -, пробел)")

    return {
        "name": name,
        "server": host,
        "port": port,
        "ip": ip4,
        "mtu": mtu,
        "public_key": pub,
        "private_key": priv,
        "pre_shared_key": data.get("peer.presharedkey", ""),
        "awg": awg,
        "enabled": True,
        "note": "",
    }


def seed_tunnels_from_yaml() -> list[dict]:
    if not REAL_PROXIES_SEED.is_file():
        return []
    blocks: list[list[str]] = []
    cur: list[str] | None = None
    for raw in REAL_PROXIES_SEED.read_text(encoding="utf-8").splitlines():
        if raw.startswith("proxies:"):
            continue
        if raw.startswith("  - name: "):
            if cur:
                blocks.append(cur)
            cur = [raw]
        elif cur is not None and raw.strip():
            cur.append(raw)
    if cur:
        blocks.append(cur)

    tunnels = []
    for blk in blocks:
        name = json.loads(blk[0].split(": ", 1)[1])
        if "(" in name and ")" in name:
            continue
        t: dict = {"name": name, "awg": {}, "pre_shared_key": "", "note": ""}
        in_awg = False
        for ln in blk[1:]:
            st = ln.strip()
            if st == "amnezia-wg-option:":
                in_awg = True
                continue
            if ":" not in st:
                continue
            k, vraw = st.split(":", 1)
            k, vraw = k.strip(), vraw.strip()
            try:
                val = json.loads(vraw)
            except Exception:
                val = vraw.strip("\"'")
            if in_awg:
                t["awg"][k] = val
            else:
                if k == "public-key":
                    t["public_key"] = str(val)
                elif k == "private-key":
                    t["private_key"] = str(val)
                elif k == "pre-shared-key":
                    t["pre_shared_key"] = str(val)
                elif k in ("server", "ip"):
                    t[k] = str(val)
                elif k in ("port", "mtu"):
                    t[k] = int(val)
        t["enabled"] = name not in STANDBY_SEED
        if name in STANDBY_SEED:
            t["note"] = "В резерве при старте — включай при необходимости"
        tunnels.append(t)
    return tunnels


def _clear_ping_entries(names: list[str]) -> None:
    try:
        pings = load_pings()
        changed = False
        for nm in names:
            if nm in pings:
                pings.pop(nm, None)
                changed = True
        if changed:
            save_pings(pings)
    except Exception:
        pass


def _rename_tunnel_refs(old_name: str, new_name: str, groups: list[dict], clients: list[dict]) -> tuple[int, int]:
    g_cnt = 0
    c_cnt = 0
    for g in groups:
        tlist = g.get("tunnels") or []
        if old_name in tlist:
            g["tunnels"] = [new_name if x == old_name else x for x in tlist]
            # deduplicate preserving order
            seen = set()
            dedup = []
            for x in g["tunnels"]:
                if x not in seen:
                    seen.add(x)
                    dedup.append(x)
            g["tunnels"] = dedup
            g_cnt += 1
    for c in clients:
        if c.get("policy") == "tunnel" and c.get("target") == old_name:
            c["target"] = new_name
            c_cnt += 1
    return g_cnt, c_cnt


def _clean_tunnel_name(raw: str) -> str:
    nm = re.sub(r"[^A-Za-z0-9._-]+", "_", (raw or "").strip()).strip("._-")
    return nm[:48]


def load_tunnels() -> list[dict]:
    return json.loads(TUNNELS_FILE.read_text(encoding="utf-8"))


def save_tunnels(tunnels: list[dict]) -> None:
    atomic_write_json(TUNNELS_FILE, tunnels, 0o600)



SETTINGS_PATH = PANEL_DIR / "settings.json"
GEOIP_PATH = Path("/etc/mihomo/geoip.metadb")


DEFAULT_PING_URL = "https://www.gstatic.com/generate_204"


def normalize_ping_url(raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return DEFAULT_PING_URL
    if len(val) > 240 or any(c.isspace() for c in val):
        raise ValueError("Некорректный URL проверки (пробелы и длина >240 запрещены)")
    parts = urllib.parse.urlsplit(val)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("URL проверки должен начинаться с http:// или https://")
    return val


def load_settings() -> dict:
    default = {"ru_direct": False, "match_target": "DIRECT", "ping_url": DEFAULT_PING_URL}
    if not SETTINGS_PATH.is_file():
        return default
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default
        try:
            purl = normalize_ping_url(str(data.get("ping_url") or ""))
        except ValueError:
            purl = DEFAULT_PING_URL
        return {
            "ru_direct": bool(data.get("ru_direct", False)),
            "match_target": str(data.get("match_target") or "DIRECT").strip() or "DIRECT",
            "ping_url": purl,
        }
    except Exception:
        return default


def save_settings(s: dict) -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    clean = {
        "ru_direct": bool(s.get("ru_direct", False)),
        "match_target": str(s.get("match_target") or "DIRECT").strip() or "DIRECT",
        "ping_url": normalize_ping_url(str(s.get("ping_url") or "")),
    }
    tmp = SETTINGS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, SETTINGS_PATH)


def load_groups() -> list[dict]:
    return json.loads(GROUPS_FILE.read_text(encoding="utf-8"))


def save_groups(groups: list[dict]) -> None:
    atomic_write_json(GROUPS_FILE, groups, 0o644)


def ensure_state() -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(PANEL_DIR, 0o700)
    if not TUNNELS_FILE.is_file():
        atomic_write_json(TUNNELS_FILE, seed_tunnels_from_yaml(), 0o600)
    if not GROUPS_FILE.is_file():
        tunnels = load_tunnels()
        active_names = [t["name"] for t in tunnels if t.get("enabled")]
        eu_names = [n for n in active_names if any(k in n for k in ("Austria", "Norway", "Netherlands", "Finland"))] or active_names
        groups = []
        for g in DEFAULT_GROUPS:
            gg = dict(g)
            if gg["mode"] in ("direct", "zapret"):
                gg["tunnels"] = []
            elif gg["id"] in ("instagram-eu", "sketchup-chrome"):
                gg["tunnels"] = list(eu_names)
            else:
                gg["tunnels"] = list(active_names)
            groups.append(gg)
        atomic_write_json(GROUPS_FILE, groups, 0o644)


def safe_tunnel_view(t: dict) -> dict:
    ttype = str(t.get("type") or "wireguard")
    awg = t.get("awg") or {}
    return {
        "type": ttype,
        "name": t["name"],
        "server": t["server"],
        "port": t["port"],
        "ip": t.get("ip", "SOCKS5" if ttype == "socks5" else ""),
        "mtu": t.get("mtu", 1500 if ttype == "socks5" else 1324),
        "has_psk": bool(t.get("pre_shared_key")),
        "has_awg": bool(awg),
        "awg_summary": (
            f"{'v2 ' if awg.get('version') == 2 else ''}jc={awg.get('jc')} j={awg.get('jmin')}-{awg.get('jmax')} s={awg.get('s1')}/{awg.get('s2')}"
            + (f"/{awg.get('s3')}/{awg.get('s4')}" if ("s3" in awg or "s4" in awg) else "")
            if awg else ""
        ),
        "openflux": bool(t.get("openflux")),
        "enabled": bool(t.get("enabled", True)),
        "note": t.get("note", ""),
    }


def parse_rule_entries(rule_name: str) -> list[str]:
    p = RULES_DIR / f"{rule_name}.yaml"
    if not p.is_file():
        return []
    out = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        st = raw.strip()
        if st.startswith("- "):
            item = st[2:].strip().strip("'\"")
            if item:
                out.append(item)
    return out


def split_rule_entries(entries: list[str]) -> tuple[list[str], list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    other: list[str] = []
    for entry in entries:
        parts = [x.strip() for x in entry.split(",")]
        kind = parts[0].upper() if parts else ""
        if kind == "DOMAIN-SUFFIX" and len(parts) == 2 and parts[1]:
            domains.append(parts[1])
        elif kind == "IP-CIDR" and len(parts) >= 2 and parts[1]:
            val = parts[1]
            if val.endswith("/32"):
                val = val[:-3]
            ips.append(val)
        else:
            other.append(entry)
    return domains, ips, other


def normalize_domain_line(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return None
    if "," in s:
        parts = [x.strip() for x in s.split(",")]
        kind = parts[0].upper()
        if kind in ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD") and len(parts) >= 2 and parts[1]:
            return f"{kind},{parts[1].lstrip('*.').lower()}"
        raise ValueError(f"Некорректный домен: {raw!r}")
    d = s.lower()
    if "://" in d:
        d = d.split("://", 1)[1].split("/", 1)[0]
    d = d.split("/", 1)[0].split(":", 1)[0].lstrip("*.").strip(".")
    if not d or " " in d or "," in d:
        raise ValueError(f"Некорректный домен: {raw!r}")
    return f"DOMAIN-SUFFIX,{d}"


def normalize_ip_line(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return None
    if "," in s:
        parts = [x.strip() for x in s.split(",")]
        kind = parts[0].upper()
        if kind in ("IP-CIDR", "IP-CIDR6") and len(parts) >= 2 and parts[1]:
            net = str(ipaddress.ip_network(parts[1], strict=False))
            return f"{kind},{net},no-resolve"
        raise ValueError(f"Некорректный IP/подсеть: {raw!r}")
    try:
        if ":" in s:
            net = str(ipaddress.ip_network(s if "/" in s else s + "/128", strict=False))
            return f"IP-CIDR6,{net},no-resolve"
        net = str(ipaddress.ip_network(s if "/" in s else s + "/32", strict=False))
        return f"IP-CIDR,{net},no-resolve"
    except ValueError:
        raise ValueError(f"Некорректный IP/подсеть: {raw!r}")


def write_rule_entries(rule_name: str, entries: list[str]) -> list[str]:
    if not RULE_NAME_RE.match(rule_name):
        raise ValueError("Некорректное имя списка")
    dedup: list[str] = []
    seen = set()
    for e in entries:
        if e and e not in seen:
            seen.add(e)
            dedup.append(e)
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    body = "payload:\n" + ("\n".join(f"  - '{e}'" for e in dedup) + "\n" if dedup else "")
    tmp = RULES_DIR / f".{rule_name}.yaml.tmp"
    tmp.write_text(body, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, RULES_DIR / f"{rule_name}.yaml")
    return dedup


def collect_rule_entries_from_body(body: dict) -> list[str]:
    if any(k in body for k in ("domains", "ips", "other")):
        out: list[str] = []
        for raw in str(body.get("domains") or "").splitlines():
            e = normalize_domain_line(raw)
            if e:
                out.append(e)
        for raw in str(body.get("ips") or "").splitlines():
            e = normalize_ip_line(raw)
            if e:
                out.append(e)
        for raw in str(body.get("other") or "").splitlines():
            e = normalize_rule_line(raw)
            if e:
                out.append(e)
        return out
    out = []
    for raw in str(body.get("text") or "").splitlines():
        e = normalize_rule_line(raw)
        if e:
            out.append(e)
    return out


def close_connections(src_ip: str = "") -> int:
    target = (src_ip or "").strip()
    if not target:
        st, data = mihomo_api("GET", "/connections", timeout=4)
        count = len(data.get("connections") or []) if st == 200 and isinstance(data, dict) else 0
        mihomo_api("DELETE", "/connections", timeout=5)
        return count
    st, data = mihomo_api("GET", "/connections", timeout=4)
    if st != 200 or not isinstance(data, dict):
        return 0
    net = None
    try:
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        net = None
    closed = 0
    for c in data.get("connections") or []:
        cid = c.get("id")
        sip = str((c.get("metadata") or {}).get("sourceIP") or "").strip()
        if not cid or not sip:
            continue
        match = False
        if net is not None:
            try:
                match = ipaddress.ip_address(sip) in net
            except ValueError:
                match = False
        else:
            match = (sip == target)
        if match:
            st_d, _ = mihomo_api("DELETE", f"/connections/{urllib.parse.quote(str(cid), safe='')}", timeout=4)
            if st_d in (200, 204):
                closed += 1
    return closed


def normalize_rule_line(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return None
    if "," in s:
        parts = [x.strip() for x in s.split(",")]
        kind = parts[0].upper()
        if kind in ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD"):
            return f"{kind},{parts[1].lstrip('*.').lower()}"
        if kind in ("IP-CIDR", "IP-CIDR6"):
            net = str(ipaddress.ip_network(parts[1], strict=False))
            return f"{kind},{net},no-resolve"
        return s
    try:
        if IPV4_RE.match(s):
            net = str(ipaddress.ip_network(s if "/" in s else s + "/32", strict=False))
            return f"IP-CIDR,{net},no-resolve"
    except ValueError:
        pass
    d = s.lower()
    if "://" in d:
        d = d.split("://", 1)[1].split("/", 1)[0]
    d = d.split("/", 1)[0].lstrip("*.").strip(".")
    if not d or " " in d:
        raise ValueError(f"Некорректная запись: {raw!r}")
    return f"DOMAIN-SUFFIX,{d}"


def write_rule_file(rule_name: str, lines_text: str) -> list[str]:
    if not RULE_NAME_RE.match(rule_name):
        raise ValueError("Некорректное имя списка")
    entries = []
    seen = set()
    for raw in (lines_text or "").splitlines():
        e = normalize_rule_line(raw)
        if e and e not in seen:
            seen.add(e)
            entries.append(e)
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    body = "payload:\n" + ("\n".join(f"  - '{e}'" for e in entries) + "\n" if entries else "")
    tmp = RULES_DIR / f".{rule_name}.yaml.tmp"
    tmp.write_text(body, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, RULES_DIR / f"{rule_name}.yaml")
    return entries


def yq(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(json.dumps(x, ensure_ascii=False) for x in v) + "]"
    return json.dumps(str(v), ensure_ascii=False)


def render_config(tunnels: list[dict], groups: list[dict], clients: list[dict] | None = None, settings: dict | None = None) -> str:
    secret = read_secret()
    c_list = clients if clients is not None else load_clients()
    active_tunnels = [t for t in tunnels if t.get("enabled", True)]
    active_names = [t["name"] for t in active_tunnels]
    active_set = set(active_names)
    group_names = {g["name"] for g in groups}

    px_lines = ["proxies:"] if tunnels else ["proxies: []"]
    for t in tunnels:
        if t.get("type") == "socks5":
            px_lines.extend([
                f"  - name: {yq(t['name'])}",
                '    type: "socks5"',
                f"    server: {yq(t['server'])}",
                f"    port: {int(t['port'])}",
                f"    udp: {'true' if t.get('udp', True) else 'false'}",
            ])
            continue
        px_lines.extend([
            f"  - name: {yq(t['name'])}",
            '    type: "wireguard"',
            f"    server: {yq(t['server'])}",
            f"    port: {int(t['port'])}",
            f"    ip: {yq(t['ip'])}",
            f"    public-key: {yq(t['public_key'])}",
            f"    private-key: {yq(t['private_key'])}",
            f"    mtu: {int(t.get('mtu', 1324))}",
            "    udp: true",
            "    remote-dns-resolve: false",
        ])
        if t.get("pre_shared_key"):
            px_lines.append(f"    pre-shared-key: {yq(t['pre_shared_key'])}")
        awg = t.get("awg") or {}
        if awg:
            px_lines.append("    amnezia-wg-option:")
            for k, v in awg.items():
                px_lines.append(f"      {k}: {yq(v)}")

    pg_lines = ["proxy-groups:"]
    rule_lines = [
        "rules:",
        "  - DOMAIN-SUFFIX,lan,DIRECT",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    ]

    # Per-client / subnet policies (SRC-IP-CIDR, evaluated after LAN rules and before domain rules)
    # Single IPs (/32) are emitted before broader subnets so host rules win over segment rules.
    ordered_clients = sorted(
        c_list,
        key=lambda c: (0 if "/" not in (c.get("ip") or "") else -(int(c["ip"].split("/")[1]) if c["ip"].split("/")[1].isdigit() else 0), c.get("ip") or ""),
    )
    for c in ordered_clients:
        pol = c.get("policy") or "default"
        if pol == "default":
            continue
        cidr = client_cidr(c["ip"])
        target = str(c.get("target") or "").strip()
        if pol == "direct":
            rule_lines.append(f"  - SRC-IP-CIDR,{cidr},DIRECT")
        elif pol == "reject":
            rule_lines.append(f"  - SRC-IP-CIDR,{cidr},REJECT")
        elif pol == "group" and target in group_names:
            rule_lines.append(f"  - SRC-IP-CIDR,{cidr},{target}")
        elif pol == "tunnel" and target in active_set:
            rule_lines.append(f"  - SRC-IP-CIDR,{cidr},{target}")

    _cfg_settings = settings if settings is not None else load_settings()
    try:
        _ping_url = normalize_ping_url(str(_cfg_settings.get("ping_url") or ""))
    except ValueError:
        _ping_url = DEFAULT_PING_URL

    for g in groups:
        gname = g["name"]
        mode = g.get("mode", "fallback")
        strict = bool(g.get("strict", False))
        chosen = [n for n in (g.get("tunnels") or []) if n in active_set]

        if mode in ("direct", "zapret"):
            pg_lines.extend([
                f"  - name: {yq(gname)}",
                "    type: select",
                '    proxies: ["DIRECT"]',
            ])
        elif mode == "strict":
            members = (chosen[:1] if chosen else []) + ["REJECT"]
            pg_lines.extend([
                f"  - name: {yq(gname)}",
                "    type: select",
                f"    proxies: {yq(members)}",
            ])
        elif mode in ("fallback", "urltest", "balance"):
            pool = chosen if chosen else list(active_names)
            if not pool:
                pg_lines.extend([
                    f"  - name: {yq(gname)}",
                    "    type: select",
                    f"    proxies: {yq(['REJECT' if strict else 'DIRECT'])}",
                ])
            elif mode == "fallback":
                pg_lines.extend([
                    f"  - name: {yq(gname)}",
                    "    type: fallback",
                    f"    url: {yq(_ping_url)}",
                    "    interval: 45",
                    f"    proxies: {yq(pool)}",
                ])
            elif mode == "urltest":
                pg_lines.extend([
                    f"  - name: {yq(gname)}",
                    "    type: url-test",
                    f"    url: {yq(_ping_url)}",
                    "    interval: 60",
                    "    tolerance: 50",
                    f"    proxies: {yq(pool)}",
                ])
            else:
                pg_lines.extend([
                    f"  - name: {yq(gname)}",
                    "    type: load-balance",
                    "    strategy: sticky-sessions",
                    f"    url: {yq(_ping_url)}",
                    "    interval: 60",
                    f"    proxies: {yq(pool)}",
                ])
        else:
            members = chosen + (["REJECT"] if strict else ["DIRECT"])
            if not members:
                members = ["DIRECT"]
            pg_lines.extend([
                f"  - name: {yq(gname)}",
                "    type: select",
                f"    proxies: {yq(members)}",
            ])

        for rname in g.get("rules") or []:
            if (RULES_DIR / f"{rname}.yaml").is_file():
                rule_lines.append(f"  - RULE-SET,{rname},{gname}")

    _gnames_set = {g["name"] for g in groups}
    if _cfg_settings.get("ru_direct"):
        rule_lines.append("  - DOMAIN-SUFFIX,ru,DIRECT")
        rule_lines.append("  - DOMAIN-SUFFIX,su,DIRECT")
        rule_lines.append("  - DOMAIN-SUFFIX,xn--p1ai,DIRECT")
        if GEOIP_PATH.is_file():
            rule_lines.append("  - GEOIP,RU,DIRECT")
    _mt = str(_cfg_settings.get("match_target") or "DIRECT").strip()
    if _mt not in ("DIRECT", "REJECT") and _mt not in _gnames_set:
        _mt = "DIRECT"
    rule_lines.append(f"  - MATCH,{_mt}")

    all_rules = sorted(p.stem for p in RULES_DIR.glob("*.yaml"))
    rp_lines = ["rule-providers:"]
    for rname in all_rules:
        rp_lines.extend([
            f"  {rname}:",
            "    type: file",
            "    behavior: classical",
            f"    path: ./rules/{rname}.yaml",
        ])

    secret_val = '""' if LAN_NO_AUTH else yq(secret)
    cors_origins_yaml = "\n".join(f"    - {o}" for o in sorted(ALLOWED_ORIGINS))
    header = f"""# Generated by mihomo-panel ({GATEWAY_NAME}: {WG_IFACE} TPROXY :7893, tun/dns disabled)
mixed-port: 7890
tproxy-port: 7893
allow-lan: true
bind-address: "*"
lan-allowed-ips:
  - 127.0.0.1/32
  - {LAN_NET_1}
  - {WG_NET}

mode: rule
log-level: info
ipv6: false
unified-delay: true
tcp-concurrent: true

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    TLS:
      ports: [443, 8443]
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

external-controller: 0.0.0.0:9090
external-ui: ./ui
secret: {secret_val}
external-controller-cors:
  allow-origins:
{cors_origins_yaml}
  allow-private-network: true

profile:
  store-selected: false

tun:
  enable: false

dns:
  enable: false
"""
    return "\n".join([
        header,
        "\n".join(px_lines),
        "",
        "\n".join(pg_lines),
        "",
        "\n".join(rp_lines),
        "",
        "\n".join(rule_lines),
        "",
    ])


def _find_mihomo_pids() -> list:
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read()
            if cmd.startswith(b"/usr/local/bin/mihomo\x00") or cmd.startswith(MIHOMO_BIN.encode() + b"\x00"):
                pids.append(pid)
        except OSError:
            continue
    return pids


def restart_mihomo_core(wait_sec: float = 15.0) -> tuple:
    import signal
    old_pids = _find_mihomo_pids()
    if not old_pids:
        st, _ = mihomo_api("PUT", "/configs?force=true", {"path": str(CONFIG_FILE)}, timeout=10)
        return (st in (200, 204)), f"fallback reload HTTP {st}"
    for pid in old_pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as e:
            return False, f"kill({pid}): {e}"
    deadline = time.time() + wait_sec
    # Wait for old pids to exit
    while time.time() < deadline:
        if not any(os.path.exists(f"/proc/{pid}") for pid in old_pids):
            break
        time.sleep(0.15)
    # Wait for new instance API /version to respond 200
    last_err = "таймаут ожидания API"
    while time.time() < deadline:
        new_pids = [x for x in _find_mihomo_pids() if x not in old_pids]
        if new_pids:
            st, body = mihomo_api("GET", "/version", timeout=3)
            if st == 200:
                return True, "ok"
            last_err = f"HTTP {st}"
        time.sleep(0.25)
    return False, last_err


def apply_config(
    tunnels: list[dict] | None = None,
    groups: list[dict] | None = None,
    clients: list[dict] | None = None,
    settings: dict | None = None,
) -> tuple[bool, str]:
    with APPLY_LOCK:
        t_data = tunnels if tunnels is not None else load_tunnels()
        g_data = groups if groups is not None else load_groups()
        c_data = clients if clients is not None else load_clients()
        cfg = render_config(t_data, g_data, c_data, settings=settings)
        CONFIG_NEW.write_text(cfg, encoding="utf-8")
        os.chmod(CONFIG_NEW, 0o600)

        p = subprocess.run(
            [MIHOMO_BIN, "-t", "-f", str(CONFIG_NEW), "-d", str(BASE)],
            capture_output=True, text=True, timeout=20,
        )
        if p.returncode != 0:
            err = (p.stdout + "\n" + p.stderr).strip()
            try:
                CONFIG_NEW.unlink()
            except OSError:
                pass
            return False, f"Проверка mihomo -t не прошла:\n{err[-800:]}"

        if CONFIG_FILE.is_file():
            shutil.copy2(CONFIG_FILE, CONFIG_PREV)
            os.chmod(CONFIG_PREV, 0o600)
        os.replace(CONFIG_NEW, CONFIG_FILE)
        os.chmod(CONFIG_FILE, 0o600)

        try:
            (BASE / 'cache.db').unlink()
        except OSError:
            pass

        ok_r, msg_r = restart_mihomo_core()
        if not ok_r:
            if CONFIG_PREV.is_file():
                shutil.copy2(CONFIG_PREV, CONFIG_FILE)
                os.chmod(CONFIG_FILE, 0o600)
                restart_mihomo_core()
            return False, f"Откат: перезапуск Mihomo не удался: {msg_r}"
        return True, "Конфиг проверен, Mihomo чисто перезапущен (сокеты WG обновлены)"


def match_domain_trace(domain: str, src_ip: str = "") -> dict:
    d = (domain or "").strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split(":", 1)[0].strip(".")
    if not d:
        return {"error": "Укажи домен или IP"}

    st, px_data = mihomo_api("GET", "/proxies", timeout=5)
    px_map = px_data.get("proxies", {}) if st == 200 and isinstance(px_data, dict) else {}

    def resolve_exit(gname: str) -> str:
        seen = set()
        cur = gname
        chain = [cur]
        while cur in px_map and cur not in seen:
            seen.add(cur)
            nxt = px_map[cur].get("now")
            if not nxt or nxt == cur:
                break
            chain.append(nxt)
            cur = nxt
        return " → ".join(chain)

    if d.endswith(".lan"):
        return {"domain": d, "rule": "DOMAIN-SUFFIX,lan", "ruleset": "builtin", "group": "DIRECT", "exit": "DIRECT"}

    is_ip = False
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(d)
        is_ip = True
        for net_s in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"):
            if ip_obj in ipaddress.ip_network(net_s):
                return {"domain": d, "rule": f"IP-CIDR,{net_s}", "ruleset": "builtin", "group": "DIRECT", "exit": "DIRECT"}
    except ValueError:
        pass

    src_clean = (src_ip or "").strip()
    if src_clean:
        client = find_client_for_ip(src_clean, load_clients())
        if client and client.get("policy") not in (None, "", "default"):
            pol = client["policy"]
            tgt = client.get("target") or ""
            cidr = client_cidr(client["ip"])
            label = f"клиент: {client.get('name') or client['ip']}"
            if pol == "direct":
                return {"domain": d, "rule": f"SRC-IP-CIDR,{cidr},DIRECT", "ruleset": label, "group": "DIRECT", "exit": "DIRECT"}
            if pol == "reject":
                return {"domain": d, "rule": f"SRC-IP-CIDR,{cidr},REJECT", "ruleset": label, "group": "REJECT", "exit": "REJECT"}
            if pol in ("group", "tunnel") and tgt:
                return {"domain": d, "rule": f"SRC-IP-CIDR,{cidr},{tgt}", "ruleset": label, "group": tgt, "exit": resolve_exit(tgt)}

    for g in load_groups():
        for rname in g.get("rules") or []:
            for entry in parse_rule_entries(rname):
                parts = [x.strip() for x in entry.split(",")]
                if len(parts) < 2:
                    continue
                kind, val = parts[0].upper(), parts[1].lower()
                matched = False
                if kind == "DOMAIN-SUFFIX" and not is_ip and (d == val or d.endswith("." + val)):
                    matched = True
                elif kind == "DOMAIN" and not is_ip and d == val:
                    matched = True
                elif kind == "DOMAIN-KEYWORD" and not is_ip and val in d:
                    matched = True
                elif kind == "IP-CIDR" and is_ip and ip_obj is not None:
                    try:
                        if ip_obj in ipaddress.ip_network(val, strict=False):
                            matched = True
                    except ValueError:
                        pass
                if matched:
                    return {
                        "domain": d,
                        "rule": entry,
                        "ruleset": rname,
                        "group": g["name"],
                        "mode": g.get("mode"),
                        "strict": bool(g.get("strict")),
                        "exit": resolve_exit(g["name"]),
                    }
    _s = load_settings()
    if _s.get("ru_direct") and not is_ip:
        for suf in ("ru", "su", "xn--p1ai"):
            if d == suf or d.endswith("." + suf):
                return {"domain": d, "rule": f"DOMAIN-SUFFIX,{suf}", "ruleset": "auto-ru", "group": "DIRECT", "exit": "DIRECT"}
    _mt = str(_s.get("match_target") or "DIRECT").strip()
    if _mt not in ("DIRECT", "REJECT") and _mt not in {g["name"] for g in load_groups()}:
        _mt = "DIRECT"
    return {"domain": d, "rule": "MATCH", "ruleset": "fallback", "group": _mt, "exit": resolve_exit(_mt) if _mt not in ("DIRECT", "REJECT") else _mt}


LOGIN_HTML = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Вход — MihomoCraze</title>
<style>
:root{--bg:#f2f4f7;--surface:#fff;--line:#d8dee6;--ink:#14191f;--muted:#52606d;--accent:#0b7a5d;--err:#b42318}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.box{width:min(380px,100%);background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:28px;box-shadow:0 8px 24px rgba(16,24,40,.06)}
h1{margin:0 0 6px;font-size:19px;font-weight:700;letter-spacing:-.02em}
p{margin:0 0 18px;color:var(--muted);font-size:13px}
label{display:block;font-size:12px;font-weight:600;margin-bottom:6px;color:var(--ink)}
input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;font:14px ui-monospace,Consolas,monospace;color:var(--ink);background:#fbfcfd}
input:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:var(--accent)}
button{width:100%;margin-top:14px;padding:10px 14px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:600 14px inherit;cursor:pointer}
button:hover{filter:brightness(1.06)}
.err{margin:0 0 14px;padding:9px 11px;border-radius:8px;background:#fef3f2;border:1px solid #fecdca;color:var(--err);font-size:13px}
.hint{margin-top:14px;font-size:12px;color:var(--muted)}
code{background:#eef1f5;padding:1px 5px;border-radius:4px;font:12px ui-monospace,Consolas,monospace}
</style>
</head>
<body>
<form class="box" method="post" action="/login">
  <h1>MihomoCraze</h1>
  <p>Управление туннелями WireGuard / AmneziaWG и маршрутами.</p>
  __ERR__
  <label for="token">Токен доступа</label>
  <input id="token" name="token" type="password" autocomplete="current-password" autofocus required>
  <button type="submit">Войти</button>
  <div class="hint">Токен лежит на шлюзе в <code>/etc/mihomo/api.secret</code> (тот же, что у Zashboard).</div>
</form>
</body>
</html>"""



def _read_text(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return default


def _run_ro(cmd: list, timeout: int = 3) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "").strip() if p.returncode == 0 else ""
    except Exception:
        return ""


def normalize_mac(raw: str) -> str:
    s = re.sub(r"[-.\s]", ":", (raw or "").strip().lower())
    if re.fullmatch(r"[0-9a-f]{12}", s):
        s = ":".join(s[i:i+2] for i in range(0, 12, 2))
    if not MAC_RE.match(s) or s in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        raise ValueError(f"Некорректный MAC-адрес: {raw!r} (ожидается aa:bb:cc:dd:ee:ff)")
    return s


def load_dhcp_reservations() -> list[dict]:
    if not DHCP_RES_FILE.is_file():
        return []
    try:
        data = json.loads(DHCP_RES_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def normalize_dns_list(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    ips = []
    for part in re.split(r"[\s,;]+", text):
        if not part:
            continue
        try:
            ip = ipaddress.IPv4Address(part)
        except ValueError:
            raise ValueError(f"Некорректный IPv4 DNS: {part!r}")
        if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            raise ValueError(f"Недопустимый адрес DNS: {part}")
        s = str(ip)
        if s not in ips:
            ips.append(s)
    if len(ips) > 3:
        raise ValueError("Можно указать не более 3 DNS-серверов")
    return ",".join(ips)


def save_dhcp_reservations(rows: list[dict]) -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_json(DHCP_RES_FILE, rows, 0o644)


def load_device_names() -> dict[str, str]:
    if not DEVICE_NAMES_FILE.is_file():
        return {}
    try:
        data = json.loads(DEVICE_NAMES_FILE.read_text(encoding="utf-8"))
        return {str(k).lower(): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_device_names(names: dict[str, str]) -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_json(DEVICE_NAMES_FILE, names, 0o644)


def load_dhcp_sync_status() -> dict:
    if not DHCP_STATUS_FILE.is_file():
        return {"ok": True, "ts": "", "count": len(load_dhcp_reservations()), "error": ""}
    try:
        return json.loads(DHCP_STATUS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"ok": False, "ts": "", "count": 0, "error": "cannot read status"}


def wait_dhcp_sync(prev_ts: str, timeout_s: float = 3.5) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        st = load_dhcp_sync_status()
        if st.get("ts") and st.get("ts") != prev_ts:
            return st
        time.sleep(0.15)
    return load_dhcp_sync_status()


def read_dnsmasq_leases() -> dict[str, dict]:
    """Returns map mac -> {ip, hostname, expires} from /var/lib/misc/dnsmasq.leases."""
    out = {}
    if not DNSMASQ_LEASES_FILE.is_file():
        return out
    try:
        for line in DNSMASQ_LEASES_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 4:
                exp = int(parts[0]) if parts[0].isdigit() else 0
                mac = parts[1].lower()
                ip_s = parts[2]
                host = "" if parts[3] == "*" else parts[3]
                out[mac] = {"ip": ip_s, "hostname": host, "expires": exp}
    except Exception:
        pass
    return out


def read_arp_table() -> list[dict]:
    """Reads IPv4 neighbor table for configured LAN and optional extra VLAN subnet."""
    raw = _run_ro(["ip", "-4", "neigh", "show"])
    rank = {"REACHABLE": 5, "DELAY": 4, "PROBE": 3, "STALE": 2, "PERMANENT": 5, "INCOMPLETE": 0, "FAILED": 0}
    best: dict[str, dict] = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 4 or "dev" not in parts:
            continue
        ip_s = parts[0]
        in_lan = _ip_in_net(ip_s, LAN_NET_1)
        in_extra = _ip_in_net(ip_s, EXTRA_LAN_NET)
        if not (in_lan or in_extra):
            continue
        dev = parts[parts.index("dev") + 1]
        if in_lan and LAN_IFACE and dev != LAN_IFACE:
            continue
        if in_extra and EXTRA_LAN_IFACE and dev != EXTRA_LAN_IFACE:
            continue
        mac = ""
        if "lladdr" in parts:
            mac = parts[parts.index("lladdr") + 1].lower()
        state = parts[-1].upper()
        cur = best.get(ip_s)
        if not cur or rank.get(state, 1) > rank.get(cur["state"], 0) or (not cur["mac"] and mac):
            best[ip_s] = {"ip": ip_s, "dev": dev, "mac": mac, "state": state}
    return list(best.values())


def segment_for_ip(ip_s: str) -> str:
    if _ip_in_net(ip_s, LAN_NET_1):
        return f"LAN ({LAN_NET_1.network_address})"
    if _ip_in_net(ip_s, EXTRA_LAN_NET):
        return EXTRA_LAN_LABEL
    if _ip_in_net(ip_s, WG_NET):
        return WG_IFACE
    return "другое"


def is_private_mac(mac: str) -> bool:
    if not MAC_RE.match((mac or "").lower()):
        return False
    try:
        return (int(mac[:2], 16) & 0x02) != 0
    except Exception:
        return False


def load_oui_db() -> dict[str, str]:
    global OUI_CACHE
    with OUI_LOCK:
        if OUI_CACHE is not None:
            return OUI_CACHE
        db: dict[str, str] = {}
        if OUI_HWDB_FILE.is_file():
            try:
                cur = None
                with OUI_HWDB_FILE.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("OUI:"):
                            cur = line[4:].split("*", 1)[0].strip().upper()
                        elif cur and "ID_OUI_FROM_DATABASE=" in line:
                            db[cur] = line.split("=", 1)[1].strip()
                            cur = None
            except Exception:
                db = {}
        OUI_CACHE = db
        return OUI_CACHE


_VENDOR_SHORT_MAP = (
    ("apple", "Apple"),
    ("xiaomi", "Xiaomi"),
    ("asustek", "ASUS"),
    ("asrock", "ASRock"),
    ("tuya", "Tuya"),
    ("bouffalo", "Bouffalo Lab"),
    ("espressif", "Espressif"),
    ("lg electronics", "LG"),
    ("routerboard", "MikroTik"),
    ("mikrotik", "MikroTik"),
    ("sony", "Sony"),
    ("intel", "Intel"),
    ("realtek", "Realtek"),
    ("samsung", "Samsung"),
    ("brother", "Brother"),
    ("tp-link", "TP-Link"),
    ("keenetic", "Keenetic"),
    ("huawei", "Huawei"),
    ("google", "Google"),
    ("raspberry pi", "Raspberry Pi"),
    ("synology", "Synology"),
    ("ubiquiti", "Ubiquiti"),
    ("hon hai", "Foxconn"),
    ("intertech services", "Yandex"),
    ("hanzsung", "Hanzsung"),
)


def short_vendor_name(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    low = s.lower()
    for needle, short in _VENDOR_SHORT_MAP:
        if needle in low:
            return short
    cleaned = re.sub(r",?\s+(Inc\.?|Co\.,?\s*Ltd\.?|Corp\.?|Corporation|Limited|Ltd\.?|AG|GmbH)$", "", s, flags=re.I).strip(" ,.")
    return (cleaned or s)[:24]


def lookup_oui_vendor(mac: str) -> tuple[str, str]:
    m = (mac or "").lower()
    if not MAC_RE.match(m) or is_private_mac(m):
        return "", ""
    prefix = m.replace(":", "")[:6].upper()
    full = load_oui_db().get(prefix, "")
    return short_vendor_name(full), full


def load_dhcp_fingerprints() -> dict[str, dict]:
    if not DHCP_FP_FILE.is_file():
        return {}
    try:
        data = json.loads(DHCP_FP_FILE.read_text(encoding="utf-8"))
        return {str(k).lower(): v for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_device_hints() -> dict[str, dict]:
    if not DEVICE_HINTS_FILE.is_file():
        return {}
    try:
        data = json.loads(DEVICE_HINTS_FILE.read_text(encoding="utf-8"))
        return {str(k).lower(): v for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_device_hints(data: dict[str, dict]) -> None:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_json(DEVICE_HINTS_FILE, data, 0o644)


def classify_dhcp_fp(req_opts: str, vendor_class: str, client_id: str = "", hostname: str = "") -> tuple[str, str]:
    vc = (vendor_class or "").strip()
    vc_l = vc.lower()
    if "msft" in vc_l:
        return "Windows", "DHCP Opt60"
    if vc_l.startswith("android-dhcp") or "android" in vc_l:
        return "Android", "DHCP Opt60"
    if "apple" in vc_l:
        return "Apple", "DHCP Opt60"
    if "udhcp" in vc_l or "busybox" in vc_l:
        return "Linux / IoT", "DHCP Opt60"

    opts = [o.strip() for o in (req_opts or "").split(",") if o.strip()]
    opt_set = set(opts)
    if opts:
        # Apple iOS/macOS Option 55 typically includes 108/114/119/252
        if ("108" in opt_set and "114" in opt_set and ("119" in opt_set or "252" in opt_set)) or req_opts in (
            "1,121,3,6,15,108,114,119,252",
            "1,121,3,6,15,119,252",
            "1,3,6,15,119,252",
        ):
            return "Apple", "DHCP Opt55"
        if "249" in opt_set and ("31" in opt_set or "44" in opt_set or "46" in opt_set):
            return "Windows", "DHCP Opt55"
        if {"26", "28", "51", "58", "59"}.issubset(opt_set):
            return "Android", "DHCP Opt55"
        if "12" in opt_set and "28" in opt_set and "42" in opt_set and "108" not in opt_set:
            return "Linux", "DHCP Opt55"
    return "", ""


def fetch_mihomo_ip_hosts() -> dict[str, set[str]]:
    by_ip: dict[str, set[str]] = {}
    st, data = mihomo_api("GET", "/connections", timeout=2)
    if st != 200 or not isinstance(data, dict):
        return by_ip
    for c in data.get("connections") or []:
        m = c.get("metadata") or {}
        sip = str(m.get("sourceIP") or "").strip()
        if not sip:
            continue
        s = by_ip.setdefault(sip, set())
        for fld in ("host", "sniffHost", "destinationIP"):
            v = str(m.get(fld) or "").strip().lower()
            if v:
                s.add(v)
    return by_ip


def classify_traffic_os(hosts_and_ips: set[str]) -> tuple[str, str]:
    if not hosts_and_ips:
        return "", ""
    for v in hosts_and_ips:
        if v.startswith("17.") or v.endswith((
            ".apple.com", ".icloud.com", ".mzstatic.com", ".edge.apple", ".apple-dns.net", ".itunes.com"
        )):
            return "Apple", "трафик Mihomo"
    for v in hosts_and_ips:
        if v in ("connectivitycheck.gstatic.com", "mtalk.google.com") or v.endswith((
            ".android.clients.google.com", "connectivitycheck.android.com"
        )):
            return "Android", "трафик Mihomo"
    for v in hosts_and_ips:
        if v in ("msftconnecttest.com", "www.msftconnecttest.com", "dns.msftncsi.com") or v.endswith((
            ".windowsupdate.com", ".microsoft.com", ".msedge.net"
        )):
            return "Windows", "трафик Mihomo"
    for v in hosts_and_ips:
        if v.endswith((".alice.yandex.net", ".appmetrica.yandex.net")):
            return "Яндекс", "трафик Mihomo"
    return "", ""


def classify_name_hint(name: str, hostname: str, vendor: str) -> tuple[str, str]:
    comb = f"{name} {hostname}".lower()
    if any(k in comb for k in ("iphone", "ipad", "macbook", "imac", "applewatch", "appltv", "apple tv", "ipn", "iph")):
        return "Apple", "имя"
    if re.search(r"\bwin[-_0-9]", comb) or "windows" in comb:
        return "Windows", "имя"
    if "yandex-station" in comb or "яндекс" in comb:
        return "Яндекс", "имя"
    if "lgwebostv" in comb or "lg-" in comb:
        return "LG", "имя"
    if "miwifi" in comb or "mirouter" in comb or "xiaomi" in comb:
        return "Xiaomi", "имя"
    if "hl1210w" in comb or "принтер" in comb:
        return "Принтер", "имя"
    if "lwip" in comb or "bouffalo" in comb or "wlan0" in comb:
        return "IoT", "имя"
    if vendor:
        return vendor, "OUI"
    return "", ""


def _snmp_enc_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _snmp_tlv(t: int, v: bytes) -> bytes:
    return bytes([t]) + _snmp_enc_len(len(v)) + v


def _snmp_enc_oid(oid: str) -> bytes:
    p = [int(x) for x in oid.split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for x in p[2:]:
        if x == 0:
            out.append(0)
        else:
            b = []
            while x:
                b.append(x & 0x7F)
                x >>= 7
            for i in range(len(b) - 1, 0, -1):
                out.append(b[i] | 0x80)
            out.append(b[0])
    return _snmp_tlv(0x06, bytes(out))


def _snmp_dec_len(buf: bytes, i: int) -> tuple[int, int]:
    b = buf[i]
    i += 1
    if b < 128:
        return b, i
    c = b & 0x7F
    return int.from_bytes(buf[i : i + c], "big"), i + c


def _snmp_dec_tlv(buf: bytes, i: int) -> tuple[int, bytes, int]:
    t = buf[i]
    l, i = _snmp_dec_len(buf, i + 1)
    return t, buf[i : i + l], i + l


def _snmp_dec_oid(v: bytes) -> str:
    p = [v[0] // 40, v[0] % 40]
    cur = 0
    for b in v[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if not (b & 0x80):
            p.append(cur)
            cur = 0
    return ".".join(map(str, p))


def _snmp_walk(host: str, comm: str, root_oid: str, timeout: float = 0.8) -> list[tuple[str, object]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    cur = root_oid
    res: list[tuple[str, object]] = []
    req_id = 10
    try:
        for _ in range(512):
            req_id += 1
            vb = _snmp_tlv(0x30, _snmp_tlv(0x30, _snmp_enc_oid(cur) + b"\x05\x00"))
            pdu = _snmp_tlv(
                0xA1,
                _snmp_tlv(0x02, req_id.to_bytes(4, "big", signed=True))
                + _snmp_tlv(0x02, b"\x00")
                + _snmp_tlv(0x02, b"\x00")
                + vb,
            )
            pkt = _snmp_tlv(0x30, _snmp_tlv(0x02, b"\x01") + _snmp_tlv(0x04, comm.encode()) + pdu)
            sock.sendto(pkt, (host, 161))
            data, _ = sock.recvfrom(4096)
            _, top, _ = _snmp_dec_tlv(data, 0)
            i = 0
            for _ in range(2):
                _, _, i = _snmp_dec_tlv(top, i)
            _, pdu_b, _ = _snmp_dec_tlv(top, i)
            j = 0
            for _ in range(3):
                _, _, j = _snmp_dec_tlv(pdu_b, j)
            _, vbl, _ = _snmp_dec_tlv(pdu_b, j)
            _, item, _ = _snmp_dec_tlv(vbl, 0)
            _, oid_b, k = _snmp_dec_tlv(item, 0)
            vt, vv, _ = _snmp_dec_tlv(item, k)
            oid = _snmp_dec_oid(oid_b)
            if not oid.startswith(root_oid + ".") or vt in (0x80, 0x81, 0x82):
                break
            if vt == 0x02:
                val: object = int.from_bytes(vv, "big", signed=True)
            elif vt == 0x04:
                val = vv
            else:
                val = (vt, vv)
            res.append((oid, val))
            cur = oid
    finally:
        sock.close()
    return res


def poll_mikrotik_fdb(force: bool = False) -> dict[str, str]:
    if not SWITCH_SNMP_HOST:
        return {}
    now = time.time()
    with SNMP_LOCK:
        if not force and (now - SNMP_CACHE["ts"]) < 12.0:
            return dict(SNMP_CACHE["fdb"])
        try:
            ifnames = SNMP_CACHE["ifnames"]
            bp_if = SNMP_CACHE["bp"]
            if force or not ifnames or not bp_if or (now - SNMP_CACHE["if_ts"]) > 180.0:
                ifnames = {
                    int(o.split(".")[-1]): v.decode(errors="ignore")
                    for o, v in _snmp_walk(SWITCH_SNMP_HOST, SWITCH_SNMP_COMM, "1.3.6.1.2.1.31.1.1.1.1")
                    if isinstance(v, (bytes, bytearray))
                }
                bp_if = {
                    int(o.split(".")[-1]): int(v)
                    for o, v in _snmp_walk(SWITCH_SNMP_HOST, SWITCH_SNMP_COMM, "1.3.6.1.2.1.17.1.4.1.2")
                    if isinstance(v, int)
                }
                SNMP_CACHE["ifnames"] = ifnames
                SNMP_CACHE["bp"] = bp_if
                SNMP_CACHE["if_ts"] = now

            fdb: dict[str, str] = {}
            for o, port in _snmp_walk(SWITCH_SNMP_HOST, SWITCH_SNMP_COMM, "1.3.6.1.2.1.17.4.3.1.2"):
                if not isinstance(port, int) or port <= 0:
                    continue
                parts = [int(x) for x in o.split(".")[-6:]]
                mac = ":".join(f"{x:02x}" for x in parts)
                ifname = ifnames.get(bp_if.get(port, -1), f"port{port}")
                fdb[mac] = ifname
            SNMP_CACHE["fdb"] = fdb
            SNMP_CACHE["ts"] = now
            return dict(fdb)
        except Exception:
            SNMP_CACHE["ts"] = now - 6.0
            return dict(SNMP_CACHE["fdb"])


def resolve_connection(ip_s: str, mac: str, seg: str, online: bool, fdb_map: dict[str, str], hint: dict) -> dict:
    ovr = str(hint.get("conn_override") or "").strip().lower()
    if ovr not in ("lan", "wifi"):
        ovr = ""
    live_port = fdb_map.get(mac, "") if mac else ""
    cached_port = str(hint.get("last_port") or "").strip()
    port = live_port or cached_port
    port_cached = bool(not live_port and cached_port)

    if seg == WG_IFACE or _ip_in_net(ip_s, WG_NET):
        return {
            "conn_type": "wg",
            "conn_label": "WG",
            "conn_detail": f"WireGuard {WG_IFACE}",
            "switch_port": "",
            "conn_override": "",
            "conn_cached": False,
        }
    if (PROTECTED_MAC and mac == PROTECTED_MAC) or ip_s == PROTECTED_IP:
        gw_det = f"{LAN_IFACE} · {GATEWAY_PORT_LABEL}" if GATEWAY_PORT_LABEL else LAN_IFACE
        return {
            "conn_type": "lan",
            "conn_label": "Шлюз",
            "conn_detail": gw_det,
            "switch_port": GATEWAY_PORT_LABEL,
            "conn_override": "",
            "conn_cached": False,
        }
    if SWITCH_SNMP_HOST and ip_s == SWITCH_SNMP_HOST:
        return {
            "conn_type": "lan",
            "conn_label": "Свитч",
            "conn_detail": SWITCH_LABEL,
            "switch_port": "switch",
            "conn_override": "",
            "conn_cached": False,
        }

    if ovr:
        lbl = "LAN" if ovr == "lan" else "Wi-Fi"
        det = f"вручную · {port}" if port else "указано вручную"
        return {
            "conn_type": ovr,
            "conn_label": lbl,
            "conn_detail": det,
            "switch_port": port,
            "conn_override": ovr,
            "conn_cached": port_cached,
        }

    if AP_PORT_NAME and port == AP_PORT_NAME:
        if MIROUTER_MAC and mac == MIROUTER_MAC:
            return {
                "conn_type": "lan",
                "conn_label": "LAN",
                "conn_detail": f"{port} (точка доступа)" + (" · кэш" if port_cached else ""),
                "switch_port": port,
                "conn_override": "",
                "conn_cached": port_cached,
            }
        return {
            "conn_type": "wifi",
            "conn_label": "Wi-Fi",
            "conn_detail": f"{AP_LABEL} · {port}" + (" · кэш" if port_cached else ""),
            "switch_port": port,
            "conn_override": "",
            "conn_cached": port_cached,
        }

    if port:
        return {
            "conn_type": "lan",
            "conn_label": "LAN",
            "conn_detail": port + (" · кэш" if port_cached else ""),
            "switch_port": port,
            "conn_override": "",
            "conn_cached": port_cached,
        }

    return {
        "conn_type": "unknown",
        "conn_label": "—",
        "conn_detail": "Офлайн / нет данных со свитча",
        "switch_port": "",
        "conn_override": "",
        "conn_cached": False,
    }


def build_devices_snapshot(with_snmp: bool = True) -> dict:
    reservations = load_dhcp_reservations()
    res_by_mac = {str(r.get("mac", "")).lower(): r for r in reservations}
    res_by_ip = {str(r.get("ip", "")): r for r in reservations}
    names = load_device_names()
    leases = read_dnsmasq_leases()
    arp_rows = read_arp_table()
    clients = load_clients()
    client_by_ip = {c.get("ip", ""): c for c in clients if c.get("ip")}

    rows: dict[tuple[str, str], dict] = {}
    seen_ips = set()
    online_ip_by_mac: dict[str, str] = {}

    def add_or_update(ip_s: str, mac: str, seg: str, online: bool, conn_state: str, hostname: str = "", lease_exp: int = 0):
        mac = (mac or "").lower()
        ip_s = (ip_s or "").strip()
        key = (ip_s, mac) if ip_s else ("", mac)
        existing = rows.get(key)
        in_lan = _ip_in_net(ip_s, LAN_NET_1)
        res_ip = res_by_ip.get(ip_s) if in_lan else None
        if res_ip and (not mac or res_ip.get("mac", "").lower() == mac):
            res = res_ip
            res_match = True
        else:
            res = None
            res_match = False
        res_mac = res_by_mac.get(mac) if (mac and in_lan and not res_match) else None
        cl = client_by_ip.get(ip_s)
        friendly = (
            (res.get("name") if res_match and res and res.get("name") else "")
            or names.get(mac, "")
            or (cl.get("name") if cl and cl.get("name") else "")
            or hostname
        )
        item = existing or {
            "ip": ip_s,
            "mac": mac,
            "name": friendly,
            "hostname": hostname,
            "segment": seg or segment_for_ip(ip_s),
            "online": False,
            "conn_state": "offline",
            "pinned": False,
            "editable_dhcp": in_lan,
            "protected": ((PROTECTED_MAC and mac == PROTECTED_MAC) or ip_s == PROTECTED_IP),
            "lease_expires": 0,
            "policy": (cl.get("policy") if cl else "default") or "default",
            "policy_target": (cl.get("target") if cl else "") or "",
            "note": (res.get("note") if res_match and res else "") or (cl.get("note") if cl else ""),
            "dns": (res.get("dns") if res_match and res else "") or "",
            "dhcp_source": "dnsmasq" if in_lan else (EXTRA_DHCP_LABEL if _ip_in_net(ip_s, EXTRA_LAN_NET) else "wgpanel"),
        }
        if not item["name"] and friendly:
            item["name"] = friendly
        if hostname and not item["hostname"]:
            item["hostname"] = hostname
        if online:
            item["online"] = True
            if conn_state in ("REACHABLE", "DELAY", "PROBE", "STALE", "PERMANENT") or item["conn_state"] == "offline":
                item["conn_state"] = conn_state
        if res_match:
            item["pinned"] = True
        if lease_exp and lease_exp > item["lease_expires"]:
            item["lease_expires"] = lease_exp
        rows[key] = item
        if ip_s:
            seen_ips.add(ip_s)
        if online and mac and ip_s:
            online_ip_by_mac[mac] = ip_s
        if res_mac and res_mac.get("ip") and res_mac.get("ip") != ip_s:
            item["pending_ip"] = res_mac["ip"]

    lan_seg_label = segment_for_ip(PROTECTED_IP)
    if PROTECTED_IP:
        add_or_update(PROTECTED_IP, PROTECTED_MAC, lan_seg_label, True, "PERMANENT", GATEWAY_NAME)
    leases_by_ip = {ls["ip"]: (mac, ls) for mac, ls in leases.items() if ls.get("ip")}
    for a in arp_rows:
        st = a["state"]
        amac = a["mac"]
        if not amac and _ip_in_net(a["ip"], LAN_NET_1):
            amac = res_by_ip.get(a["ip"], {}).get("mac", "") or (leases_by_ip.get(a["ip"], ("", {}))[0])
        if not amac and st in ("INCOMPLETE", "FAILED"):
            continue
        online = st in ("REACHABLE", "DELAY", "PROBE", "STALE", "PERMANENT")
        lease = leases.get(amac, {}) if (amac and _ip_in_net(a["ip"], LAN_NET_1)) else {}
        add_or_update(
            a["ip"],
            amac,
            segment_for_ip(a["ip"]),
            online,
            st,
            lease.get("hostname", ""),
            lease.get("expires", 0) if lease.get("ip") == a["ip"] else 0,
        )
    now_ts = int(time.time())
    for mac, ls in leases.items():
        if ls["ip"] not in seen_ips:
            is_act = ls["expires"] > now_ts
            add_or_update(ls["ip"], mac, lan_seg_label, is_act, "lease" if is_act else "offline", ls["hostname"], ls["expires"])
    for r in reservations:
        rip = str(r.get("ip") or "").strip()
        rmac = str(r.get("mac") or "").strip().lower()
        if (rip, rmac) not in rows:
            add_or_update(rip, rmac, lan_seg_label, False, "offline", "", 0)
            if rmac in online_ip_by_mac:
                rows[(rip, rmac)]["current_ip"] = online_ip_by_mac[rmac]

    # Drop unpinned STALE ARP shadows when the same MAC has a stronger entry (active lease or REACHABLE/DELAY/PROBE/PERMANENT)
    strong_macs = set()
    for item in rows.values():
        mac = item["mac"]
        if not mac:
            continue
        if item["conn_state"] in ("REACHABLE", "DELAY", "PROBE", "PERMANENT") or item["lease_expires"] > now_ts:
            strong_macs.add(mac)

    filtered_items = []
    for item in rows.values():
        mac = item["mac"]
        if (
            mac
            and mac in strong_macs
            and item["conn_state"] == "STALE"
            and item["lease_expires"] <= now_ts
            and not item["pinned"]
            and item["policy"] == "default"
        ):
            continue
        filtered_items.append(item)

    fdb_map = poll_mikrotik_fdb() if with_snmp else dict(SNMP_CACHE.get("fdb") or {})
    ip_hosts = fetch_mihomo_ip_hosts() if with_snmp else {}
    dhcp_fps = load_dhcp_fingerprints()
    with HINTS_LOCK:
        hints = load_device_hints()
        hints_dirty = False
        now_hint = int(time.time())

        for item in filtered_items:
            mac = item.get("mac") or ""
            ip_s = item.get("ip") or ""
            priv = is_private_mac(mac)
            vendor, vendor_full = lookup_oui_vendor(mac)
            fp = dhcp_fps.get(mac, {}) if mac else {}
            hint = hints.get(mac, {}) if mac else {}

            if mac and mac in fdb_map:
                live_port = fdb_map[mac]
                if hint.get("last_port") != live_port:
                    hint = dict(hint)
                    hint["last_port"] = live_port
                    hint["port_ts"] = now_hint
                    hints[mac] = hint
                    hints_dirty = True

            # Determine OS / ecosystem guess
            os_guess, os_source = classify_dhcp_fp(
                fp.get("req_opts", ""),
                fp.get("vendor_class", ""),
                fp.get("client_id", ""),
                fp.get("hostname", "") or item.get("hostname", ""),
            )
            tr_guess, tr_src = classify_traffic_os(ip_hosts.get(ip_s, set()))
            if tr_guess and mac:
                if hint.get("os_guess") != tr_guess or hint.get("os_source") != tr_src:
                    hint = dict(hint)
                    hint["os_guess"] = tr_guess
                    hint["os_source"] = tr_src
                    hint["os_ts"] = now_hint
                    hints[mac] = hint
                    hints_dirty = True
            if not os_guess and tr_guess:
                os_guess, os_source = tr_guess, tr_src
            if not os_guess and hint.get("os_guess"):
                os_guess = str(hint.get("os_guess") or "")
                os_source = str(hint.get("os_source") or "кэш трафика")
            if not os_guess:
                os_guess, os_source = classify_name_hint(item.get("name", ""), item.get("hostname", ""), vendor)

            conn_meta = resolve_connection(ip_s, mac, item.get("segment", ""), bool(item.get("online")), fdb_map, hint)

            badge_parts = []
            if os_guess:
                badge_parts.append(os_guess)
            if priv:
                badge_parts.append("частный MAC")
            item["private_mac"] = priv
            item["vendor"] = vendor
            item["vendor_full"] = vendor_full
            item["os_guess"] = os_guess
            item["os_source"] = os_source
            item["dhcp_req_opts"] = fp.get("req_opts", "")
            item["dhcp_vendor_class"] = fp.get("vendor_class", "")
            item["device_badge"] = " · ".join(badge_parts)
            item.update(conn_meta)

        if hints_dirty:
            save_device_hints(hints)

    devices = sorted(
        filtered_items,
        key=lambda x: (
            0 if x["online"] else 1,
            0 if x["segment"] == lan_seg_label else (1 if EXTRA_LAN_NET and x["segment"] == EXTRA_LAN_LABEL else 2),
            tuple(int(o) for o in x["ip"].split(".")) if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", x["ip"]) else (999, 999, 999, 999),
        ),
    )
    lan_hosts = list(LAN_NET_1.hosts())
    lan_range_str = f"{lan_hosts[1]}–{lan_hosts[-1]}" if len(lan_hosts) >= 2 else str(LAN_NET_1)
    return {
        "ok": True,
        "pool": DHCP_POOL_LABEL or str(LAN_NET_1),
        "gateway_ip": PROTECTED_IP,
        "gateway_name": GATEWAY_NAME,
        "lan_range": lan_range_str,
        "devices": devices,
        "reservations": reservations,
        "sync_status": load_dhcp_sync_status(),
    }


def lookup_ip_device_meta() -> dict[str, dict]:
    snap = build_devices_snapshot(with_snmp=False)
    meta: dict[str, dict] = {}
    for d in snap["devices"]:
        ip_s = d.get("ip") or ""
        if not ip_s:
            continue
        cur = meta.get(ip_s)
        if not cur or (d["online"] and not cur["online"]) or (d["pinned"] and not cur["pinned"]):
            meta[ip_s] = {
                "mac": d.get("mac") or "",
                "pinned": bool(d.get("pinned")),
                "name": d.get("name") or "",
                "segment": d.get("segment") or segment_for_ip(ip_s),
                "editable_dhcp": bool(d.get("editable_dhcp")),
                "online": bool(d.get("online")),
            }
    return meta


def _get_wan_alt_safe() -> dict:
    try:
        return wan_helper_call({"action": "get_wan_alt_status"}, timeout=2.5)
    except Exception as e:
        return {"ok": False, "error": str(e)[:120]}


def get_wan_status() -> dict:
    """Read-only WAN/PPPoE (ppp0) and TPROXY routing snapshot — zero secrets."""
    ppp_ip = ""
    ppp_peer = ""
    ppp_up = False
    addr_out = _run_ro(["ip", "-4", "-o", "addr", "show", "ppp0"])
    if addr_out:
        ppp_up = True
        m_ip = re.search(r"inet\s+([0-9.]+)", addr_out)
        if m_ip:
            ppp_ip = m_ip.group(1)
        m_peer = re.search(r"peer\s+([0-9.]+)", addr_out)
        if m_peer:
            ppp_peer = m_peer.group(1)

    mtu = int(_read_text("/sys/class/net/ppp0/mtu", "0") or 0) if ppp_up else 0
    rx = int(_read_text("/sys/class/net/ppp0/statistics/rx_bytes", "0") or 0) if ppp_up else 0
    tx = int(_read_text("/sys/class/net/ppp0/statistics/tx_bytes", "0") or 0) if ppp_up else 0

    phys_if = os.environ.get("MC_WAN_PHYS_IFACE", "eth0")
    phys_speed = _read_text(f"/sys/class/net/{phys_if}/speed", "")
    phys_carrier = _read_text(f"/sys/class/net/{phys_if}/carrier", "0") == "1"

    svc_out = _run_ro(["systemctl", "show", "pppoe-rt", "-p", "ActiveState", "-p", "ActiveEnterTimestamp"])
    svc_state = "unknown"
    svc_since = ""
    for line in svc_out.splitlines():
        if line.startswith("ActiveState="):
            svc_state = line.split("=", 1)[1].strip()
        elif line.startswith("ActiveEnterTimestamp="):
            svc_since = line.split("=", 1)[1].strip()

    tp_ifaces = []
    tp_enp1s0_ips = []
    tp_port = 7893
    tp_mark = "0x200"
    nft_txt = _read_text("/etc/nftables.conf", "")
    m_tp = re.search(r"table\s+inet\s+mihomo_tproxy\s*\{([\s\S]*?)^\}", nft_txt, re.M)
    if m_tp:
        block = m_tp.group(1)
        m_port = re.search(r"tproxy\s+ip\s+to\s+[0-9.]+:(\d+)", block)
        if m_port:
            tp_port = int(m_port.group(1))
        m_mk = re.search(r"meta\s+mark\s+set\s+(0x[0-9a-fA-F]+)", block)
        if m_mk:
            tp_mark = hex(int(m_mk.group(1), 16))
        m_iif = re.search(r'iifname\s*!=\s*\{([^}]+)\}\s*return', block)
        if m_iif:
            tp_ifaces = [x.strip().strip('"') for x in m_iif.group(1).split(",") if x.strip()]
        for m_s in re.finditer(r'iifname\s+"enp1s0"\s+ip\s+saddr\s*!=\s*\{?([^}\n]+?)\}?\s*return', block):
            raw = m_s.group(1)
            tp_enp1s0_ips = [x.strip() for x in raw.split(",") if x.strip()]

    client_names = {}
    try:
        for c in load_clients():
            if c.get("ip") and c.get("name"):
                client_names[c["ip"]] = c["name"]
    except Exception:
        pass

    segments = []
    for iface in tp_ifaces:
        if iface == WG_IFACE:
            segments.append({"iface": WG_IFACE, "label": f"{WG_IFACE} (WireGuard)", "scope": str(WG_NET), "kind": "subnet"})
        elif EXTRA_LAN_IFACE and iface == EXTRA_LAN_IFACE:
            segments.append({"iface": EXTRA_LAN_IFACE, "label": f"{EXTRA_LAN_LABEL} ({EXTRA_LAN_IFACE})", "scope": str(EXTRA_LAN_NET or ""), "kind": "subnet"})
        elif iface == LAN_IFACE:
            if tp_enp1s0_ips:
                for ip in tp_enp1s0_ips:
                    nm = client_names.get(ip, "")
                    segments.append({"iface": LAN_IFACE, "label": nm or ip, "scope": ip, "kind": "host"})
            else:
                segments.append({"iface": LAN_IFACE, "label": f"LAN ({LAN_IFACE})", "scope": str(LAN_NET_1), "kind": "subnet"})
        else:
            segments.append({"iface": iface, "label": iface, "scope": "", "kind": "subnet"})

    rule_out = _run_ro(["ip", "rule", "show"])
    rule_ok = "fwmark 0x200 lookup 200" in rule_out

    route_out = _run_ro(["ip", "route", "show"])
    defaults = [l for l in route_out.splitlines() if l.startswith("default ")]
    extra = []
    for l in route_out.splitlines():
        cidr = l.split()[0] if l.split() else ""
        if cidr in _ROUTE_LABELS:
            extra.append({"label": _ROUTE_LABELS[cidr], "route": l})
        elif EXTRA_LAN_NET and cidr == str(EXTRA_LAN_NET):
            extra.append({"label": EXTRA_LAN_LABEL, "route": l})
        elif cidr == str(WG_NET):
            extra.append({"label": f"WireGuard {WG_IFACE}", "route": l})
        elif cidr == str(LAN_NET_1):
            extra.append({"label": "LAN", "route": l})

    return {
        "ok": True,
        "ppp": {
            "up": ppp_up,
            "iface": "ppp0",
            "ip": ppp_ip,
            "peer": ppp_peer,
            "mtu": mtu,
            "rx_bytes": rx,
            "tx_bytes": tx,
            "phys_iface": phys_if,
            "phys_carrier": phys_carrier,
            "phys_speed_mbps": int(phys_speed) if phys_speed.isdigit() else 0,
            "service_state": svc_state,
            "service_since": svc_since,
        },
        "tproxy": {
            "enabled": bool(tp_ifaces),
            "port": tp_port,
            "mark": tp_mark,
            "table": 200,
            "rule_ok": rule_ok,
            "segments": segments,
            "excludes": ["RFC1918 / LAN", "DNS :53", "non-IPv4"],
        },
        "routes": {
            "defaults": defaults,
            "extra": extra,
        },
        "shield": {
            "syncookies": _read_text("/proc/sys/net/ipv4/tcp_syncookies", "0") == "1",
            "syn_backlog": int(_read_text("/proc/sys/net/ipv4/tcp_max_syn_backlog", "0") or 0),
            "conntrack_count": int(_read_text("/proc/sys/net/netfilter/nf_conntrack_count", "0") or 0),
            "conntrack_max": int(_read_text("/proc/sys/net/netfilter/nf_conntrack_max", "0") or 0),
            "wan_new_conn_limit": "35/s (burst 80)" if "wan_in_rate" in nft_txt else "off",
            "icmp_wan_limit": "15/s (burst 30)" if "icmp type" in nft_txt and "limit rate" in nft_txt else "off",
        },
        "wan_alt": _get_wan_alt_safe(),
    }


def wan_helper_call(payload: dict, timeout: float = 45.0) -> dict:
    """Call the root-owned WAN helper over a local Unix socket."""
    s = None
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(str(WAN_HELPER_SOCKET))
        s.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise ValueError("WAN-хелпер не вернул ответ")
        res = json.loads(line)
        if not isinstance(res, dict):
            raise ValueError("Некорректный ответ WAN-хелпера")
        if not res.get("ok"):
            raise ValueError(str(res.get("error") or "Ошибка WAN-хелпера"))
        return res
    except FileNotFoundError:
        raise ValueError("WAN-хелпер не запущен (mihomo-wan-helper.service)")
    except socket.timeout:
        raise ValueError("WAN-хелпер не ответил вовремя")
    except json.JSONDecodeError as e:
        raise ValueError(f"Некорректный JSON от WAN-хелпера: {e}")
    except OSError as e:
        raise ValueError(f"Ошибка связи с WAN-хелпером: {e}")
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def get_wan_config_view(include_password: bool = False) -> dict:
    res = wan_helper_call({"action": "get_config", "include_password": include_password})
    wan = get_wan_status()
    return {
        "config": res.get("config") or {},
        "runtime": wan.get("ppp") or {},
        "routes": wan.get("routes") or {},
        "tproxy": wan.get("tproxy") or {},
    }


def build_wan_export() -> dict:
    res = wan_helper_call({"action": "get_config", "include_password": True})
    return {
        "format": "mihomo-panel-wan-pppoe",
        "version": 1,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source": f"{GATEWAY_NAME} ({PROTECTED_IP})" if PROTECTED_IP else GATEWAY_NAME,
        "note": "Файл содержит пароль PPPoE — храни аккуратно.",
        "config": res.get("config") or {},
    }


def build_dns_export() -> dict:
    res = wan_helper_call({"action": "get_dns_config"})
    dns = res.get("dns") or {}
    return {
        "format": "mihomo-panel-dns",
        "version": 1,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source": f"{GATEWAY_NAME} ({PROTECTED_IP})" if PROTECTED_IP else GATEWAY_NAME,
        "note": "Настройки dnsmasq и dnscrypt-proxy; секретов нет.",
        "servers": dns.get("servers") or [],
        "dnsmasq": dns.get("dnsmasq") or {},
        "dnscrypt": dns.get("dnscrypt") or {},
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _ext_origin(self) -> str:
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        path = urllib.parse.urlparse(self.path).path
        if origin.startswith("chrome-extension://") and path == "/api/openflux/cookies/save" and self._is_lan_client():
            return origin
        return ""

    def _send(self, code: int, ctype: str, body: bytes, headers: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        ext_orig = self._ext_origin()
        if ext_orig:
            self.send_header("Access-Control-Allow-Origin", ext_orig)
            self.send_header("Vary", "Origin")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict):
        self._send(code, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def do_OPTIONS(self):
        ext_orig = self._ext_origin()
        if not ext_orig:
            self._json(403, {"ok": False, "error": "CORS не разрешён"})
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ext_orig)
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Vary", "Origin")
        self.end_headers()

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith(COOKIE_NAME + "="):
                return part.split("=", 1)[1].strip()
        return ""

    def _is_lan_client(self) -> bool:
        try:
            raw_ip = str(self.client_address[0] or "")
            if raw_ip.startswith("::ffff:"):
                raw_ip = raw_ip[7:]
            addr = ipaddress.ip_address(raw_ip)
            return any(addr in net for net in LAN_NO_AUTH_NETS)
        except ValueError:
            return False

    def _origin_ok(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        if not origin:
            return True
        if origin in ALLOWED_ORIGINS or bool(self._ext_origin()):
            return True
        try:
            u = urllib.parse.urlparse(origin)
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if u.scheme in ("http", "https") and host_hdr and u.netloc.lower() == host_hdr:
                return True
        except Exception:
            pass
        return False

    def _is_authed(self) -> bool:
        if LAN_NO_AUTH and self._is_lan_client():
            return True
        tok = read_secret()
        ctok = self._cookie_token()
        if ctok and hmac.compare_digest(ctok, tok):
            return True
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            btok = auth[7:].strip()
            if btok and hmac.compare_digest(btok, tok):
                return True
        return False

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or "0")
        if n > 2_000_000:
            raise ValueError("Слишком большой запрос")
        return self.rfile.read(n) if n > 0 else b""

    def _read_json(self) -> dict:
        raw = self._read_body()
        return json.loads(raw.decode("utf-8")) if raw else {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            self._json(200, {"ok": True})
            return

        qt = (qs.get("t") or [""])[0]
        if path == "/" and qt and hmac.compare_digest(qt, read_secret()):
            self._send(303, "text/plain; charset=utf-8", b"", {
                "Location": "/",
                "Set-Cookie": f"{COOKIE_NAME}={read_secret()}; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000",
            })
            return

        if not self._is_authed():
            if path.startswith("/api/"):
                self._json(401, {"ok": False, "error": "Требуется авторизация"})
            else:
                self._send(403, "text/html; charset=utf-8", LOGIN_HTML.replace("__ERR__", "").encode("utf-8"))
            return

        if path == "/":
            html = UI_HTML.read_bytes()
            if LAN_NO_AUTH and self._is_lan_client():
                html = html.replace(
                    b'<form method="post" action="/logout" style="margin:0">\n        <button class="btn" type="submit">\xd0\x92\xd1\x8b\xd1\x85\xd0\xbe\xd0\xb4</button>\n      </form>',
                    b'<span class="badge badge-ok" title="\xd0\x94\xd0\xbe\xd1\x81\xd1\x82\xd1\x83\xd0\xbf \xd0\xb1\xd0\xb5\xd0\xb7 \xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8f \xd1\x82\xd0\xbe\xd0\xbb\xd1\x8c\xd0\xba\xd0\xbe \xd0\xb8\xd0\xb7 \xd0\xbb\xd0\xbe\xd0\xba\xd0\xb0\xd0\xbb\xd1\x8c\xd0\xbd\xd0\xbe\xd0\xb9 \xd1\x81\xd0\xb5\xd1\x82\xd0\xb8">LAN</span>',
                )
            self._send(200, "text/html; charset=utf-8", html)
            return

        if path == "/api/wan":
            self._json(200, get_wan_status())
            return
        if path == "/api/wan/alt":
            try:
                res = wan_helper_call({"action": "get_wan_alt_status"}, timeout=8.0)
                self._json(200, res)
            except ValueError as e:
                self._json(503, {"ok": False, "error": str(e)})
            return
        if path == "/api/wan/config":
            try:
                view = get_wan_config_view(False)
                self._json(200, {"ok": True, **view})
            except ValueError as e:
                self._json(503, {"ok": False, "error": str(e)})
            return
        if path == "/api/wan/export":
            try:
                data = build_wan_export()
            except ValueError as e:
                self._json(503, {"ok": False, "error": str(e)})
                return
            fn = f"wan-pppoe-{_gateway_slug()}-" + time.strftime("%Y%m%d-%H%M%S") + ".json"
            body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", body, {
                "Content-Disposition": f'attachment; filename="{fn}"',
            })
            return
        if path == "/api/openflux/overview":
            try:
                res = wan_helper_call({"action": "of_overview"}, timeout=20)
                t_map = {t["name"]: t for t in load_tunnels()}
                for loc in res.get("locals") or []:
                    mt = t_map.get(loc["name"])
                    loc["in_mihomo"] = bool(mt)
                    loc["enabled"] = bool(mt.get("enabled", True)) if mt else False
                self._json(200, res)
            except ValueError as e:
                self._json(503, {"ok": False, "error": str(e)})
            return
        if path == "/api/extension/download":
            ext_dir = BASE_DIR / "extension"
            if not ext_dir.is_dir():
                ext_dir = Path("/opt/mihomo-panel/extension")
            if not ext_dir.is_dir():
                self._json(404, {"ok": False, "error": "Папка плагина extension/ не найдена"})
                return
            ext_root = ext_dir.resolve()
            skip_parts = {".git", "__pycache__"}
            skip_names = {".DS_Store", "Thumbs.db"}
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for p in sorted(ext_dir.rglob("*")):
                    if not p.is_file():
                        continue
                    rel = p.relative_to(ext_dir)
                    if any(part in skip_parts for part in rel.parts) or p.name in skip_names or p.suffix == ".pyc":
                        continue
                    rp = p.resolve()
                    try:
                        rp.relative_to(ext_root)
                    except ValueError:
                        continue
                    zf.write(rp, arcname=rel.as_posix())
            self._send(200, "application/zip", buf.getvalue(), {
                "Content-Disposition": 'attachment; filename="mihomocraze-extension.zip"',
            })
            return
        if path == "/assets/mihomocraze-extension.png":
            img_path = BASE_DIR / "assets" / "mihomocraze-extension.png"
            if not img_path.is_file():
                img_path = Path("/opt/mihomo-panel/assets/mihomocraze-extension.png")
            rp = img_path.resolve()
            if not rp.is_file() or rp.parent.name != "assets" or rp.name != "mihomocraze-extension.png":
                self._json(404, {"ok": False, "error": "Изображение не найдено"})
                return
            self._send(200, "image/png", rp.read_bytes())
            return
        if path == "/api/dns/config":
            try:
                res = wan_helper_call({"action": "get_dns_config"})
                self._json(200, {"ok": True, **(res.get("dns") or {})})
            except ValueError as e:
                self._json(503, {"ok": False, "error": str(e)})
            return
        if path == "/api/dns/export":
            try:
                data = build_dns_export()
            except ValueError as e:
                self._json(503, {"ok": False, "error": str(e)})
                return
            fn = f"dns-config-{_gateway_slug()}-" + time.strftime("%Y%m%d-%H%M%S") + ".json"
            body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", body, {
                "Content-Disposition": f'attachment; filename="{fn}"',
            })
            return
        if path == "/api/devices":
            self._json(200, build_devices_snapshot())
            return
        if path == "/api/state":
            st_v, ver = mihomo_api("GET", "/version", timeout=4)
            st_p, px = mihomo_api("GET", "/proxies", timeout=4)
            px_map = px.get("proxies", {}) if st_p == 200 and isinstance(px, dict) else {}

            pings = load_pings()
            tunnels = []
            for t in load_tunnels():
                v = safe_tunnel_view(t)
                live = px_map.get(t["name"]) or {}
                hist = live.get("history") or []
                cached = pings.get(t["name"]) or {}
                if hist:
                    v["delay"] = hist[-1].get("delay")
                    v["alive"] = live.get("alive")
                    v["ping_ts"] = cached.get("ts") or ""
                    v["ping_cached"] = False
                elif cached:
                    v["delay"] = cached.get("delay")
                    v["alive"] = cached.get("alive")
                    v["ping_ts"] = cached.get("ts") or ""
                    v["ping_cached"] = True
                else:
                    v["delay"] = None
                    v["alive"] = live.get("alive") if hist else None
                    v["ping_ts"] = ""
                    v["ping_cached"] = False
                tunnels.append(v)

            groups = []
            for g in load_groups():
                gg = dict(g)
                live = px_map.get(g["name"]) or {}
                gg["now"] = live.get("now")
                groups.append(gg)

            rules_meta = {p.stem: len(parse_rule_entries(p.stem)) for p in sorted(RULES_DIR.glob("*.yaml"))}

            self._json(200, {
                "ok": True,
                "mihomo_ok": st_v == 200,
                "mihomo_version": ver.get("version") if isinstance(ver, dict) else "",
                "gateway_ip": PROTECTED_IP,
                "gateway_name": GATEWAY_NAME,
                "tunnels": tunnels,
                "groups": groups,
                "rules": rules_meta,
                "clients": load_clients(),
                "settings": load_settings(),
                "has_geoip": GEOIP_PATH.is_file(),
            })
            return

        if path == "/api/connections":
            st, data = mihomo_api("GET", "/connections", timeout=4)
            if st != 200 or not isinstance(data, dict):
                self._json(200, {"ok": True, "mihomo_ok": False, "connections": [], "clients": [], "downloadTotal": 0, "uploadTotal": 0})
                return
            saved_clients = load_clients()
            dev_meta = lookup_ip_device_meta()
            raw_conns = data.get("connections") or []
            conns_out = []
            agg: dict[str, dict] = {}

            for sc in saved_clients:
                dm = dev_meta.get(sc["ip"]) or {}
                agg[sc["ip"]] = {
                    "ip": sc["ip"],
                    "name": sc.get("name") or dm.get("name") or "",
                    "mac": dm.get("mac") or "",
                    "pinned": bool(dm.get("pinned")),
                    "segment": dm.get("segment") or segment_for_ip(sc["ip"]),
                    "editable_dhcp": _ip_in_net(sc["ip"], LAN_NET_1),
                    "policy": sc.get("policy") or "default",
                    "target": sc.get("target") or "",
                    "note": sc.get("note") or "",
                    "saved": True,
                    "active": False,
                    "conns": 0,
                    "download": 0,
                    "upload": 0,
                    "protocols": [],
                    "chains": [],
                    "domains": [],
                }

            for c in raw_conns:
                m = c.get("metadata") or {}
                src_ip = str(m.get("sourceIP") or "").strip()
                host = str(m.get("host") or m.get("destinationIP") or "").strip()
                dst_port = str(m.get("destinationPort") or "")
                net = str(m.get("network") or "").lower()
                rule = str(c.get("rule") or "")
                rule_payload = str(c.get("rulePayload") or "")
                chains = list(c.get("chains") or [])
                dl = int(c.get("download") or 0)
                ul = int(c.get("upload") or 0)

                matched = find_client_for_ip(src_ip, saved_clients)
                dm_src = dev_meta.get(src_ip) or {}
                cname = (matched.get("name") or "") if matched else ""
                if not cname:
                    cname = dm_src.get("name") or ""
                cpol = (matched.get("policy") or "default") if matched else "default"
                ctgt = (matched.get("target") or "") if matched else ""
                exit_chain = " → ".join(reversed(chains)) if chains else "DIRECT"

                conns_out.append({
                    "id": c.get("id") or "",
                    "src_ip": src_ip,
                    "src_port": str(m.get("sourcePort") or ""),
                    "client_name": cname,
                    "host": host,
                    "dst_port": dst_port,
                    "network": net,
                    "type": str(m.get("type") or ""),
                    "rule": rule,
                    "rule_payload": rule_payload,
                    "chains": chains,
                    "exit": exit_chain,
                    "download": dl,
                    "upload": ul,
                    "start": c.get("start") or "",
                })

                if src_ip:
                    if src_ip not in agg:
                        agg[src_ip] = {
                            "ip": src_ip,
                            "name": cname,
                            "mac": dm_src.get("mac") or "",
                            "pinned": bool(dm_src.get("pinned")),
                            "segment": dm_src.get("segment") or segment_for_ip(src_ip),
                            "editable_dhcp": _ip_in_net(src_ip, LAN_NET_1),
                            "policy": cpol,
                            "target": ctgt,
                            "note": (matched.get("note") or "") if matched else "",
                            "saved": False,
                            "matched_cidr": matched["ip"] if (matched and matched["ip"] != src_ip) else "",
                            "active": True,
                            "conns": 0,
                            "download": 0,
                            "upload": 0,
                            "protocols": [],
                            "chains": [],
                            "domains": [],
                        }
                    row = agg[src_ip]
                    row["active"] = True
                    row["conns"] += 1
                    row["download"] += dl
                    row["upload"] += ul
                    if net and net not in row["protocols"]:
                        row["protocols"].append(net)
                    exit_leaf = chains[0] if chains else "DIRECT"
                    if exit_leaf not in row["chains"]:
                        row["chains"].append(exit_leaf)
                    if host and host not in row["domains"] and len(row["domains"]) < 6:
                        row["domains"].append(host)

            clients_out = sorted(
                agg.values(),
                key=lambda x: (0 if x["active"] else 1, -x["conns"], -(x["download"] + x["upload"]), x["ip"]),
            )
            conns_out.sort(key=lambda x: (-(x["download"] + x["upload"]), x["src_ip"], x["host"]))

            self._json(200, {
                "ok": True,
                "mihomo_ok": True,
                "downloadTotal": int(data.get("downloadTotal") or 0),
                "uploadTotal": int(data.get("uploadTotal") or 0),
                "count": len(conns_out),
                "connections": conns_out[:200],
                "clients": clients_out,
            })
            return

        if path == "/api/rules/detail":
            rname = (qs.get("name") or [""])[0]
            if not RULE_NAME_RE.match(rname):
                self._json(400, {"ok": False, "error": "Некорректное имя списка"})
                return
            entries = parse_rule_entries(rname)
            domains, ips, other = split_rule_entries(entries)
            self._json(200, {
                "ok": True,
                "name": rname,
                "entries": entries,
                "text": "\n".join(entries),
                "domains": domains,
                "ips": ips,
                "other": other,
                "domains_text": "\n".join(domains),
                "ips_text": "\n".join(ips),
                "other_text": "\n".join(other),
            })
            return

        if path == "/api/trace":
            dom = (qs.get("domain") or [""])[0]
            src = (qs.get("src_ip") or [""])[0]
            self._json(200, {"ok": True, **match_domain_trace(dom, src)})
            return

        self._json(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/login":
            raw = self._read_body().decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(raw)
            tok = (form.get("token") or [""])[0].strip()
            if tok and hmac.compare_digest(tok, read_secret()):
                self._send(303, "text/plain; charset=utf-8", b"", {
                    "Location": "/",
                    "Set-Cookie": f"{COOKIE_NAME}={read_secret()}; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000",
                })
            else:
                msg = '<div class="err">Неверный токен. Проверь <code>/etc/mihomo/api.secret</code>.</div>'
                self._send(403, "text/html; charset=utf-8", LOGIN_HTML.replace("__ERR__", msg).encode("utf-8"))
            return

        if path == "/logout":
            self._send(303, "text/plain; charset=utf-8", b"", {
                "Location": "/",
                "Set-Cookie": f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
            })
            return

        if not self._is_authed():
            self._json(401, {"ok": False, "error": "Требуется авторизация"})
            return

        if not self._origin_ok():
            self._json(403, {"ok": False, "error": "Недопустимый Origin запроса"})
            return

        try:
            body = self._read_json()
        except Exception as e:
            self._json(400, {"ok": False, "error": f"Некорректный JSON: {e}"})
            return

        try:
            if path == "/api/tunnels/add":
                overwrite = bool(body.get("overwrite", False))
                t = parse_wg_conf(body.get("conf") or "", body.get("name") or "")
                t["enabled"] = bool(body.get("enabled", True))
                note_in = str(body.get("note") or "")[:120]
                tunnels = load_tunnels()
                idx = next((i for i, x in enumerate(tunnels) if x["name"] == t["name"]), None)
                if idx is not None:
                    if not overwrite:
                        self._json(409, {"ok": False, "error": f"Туннель «{t['name']}» уже существует (включи «Обновить, если имя совпадает» или нажми «Заменить»)"})
                        return
                    t["note"] = note_in if note_in else (tunnels[idx].get("note") or "")
                    tunnels[idx] = t
                    ok, msg = apply_config(tunnels=tunnels)
                    if not ok:
                        self._json(400, {"ok": False, "error": msg})
                        return
                    save_tunnels(tunnels)
                    _clear_ping_entries([t["name"]])
                    self._json(200, {"ok": True, "updated": True, "message": f"Туннель «{t['name']}» обновлён (группы и клиенты сохранены). {msg}", "tunnel": safe_tunnel_view(t)})
                    return
                t["note"] = note_in
                tunnels.append(t)
                ok, msg = apply_config(tunnels=tunnels)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(tunnels)
                self._json(200, {"ok": True, "updated": False, "message": f"Туннель «{t['name']}» добавлен. {msg}", "tunnel": safe_tunnel_view(t)})
                return

            if path == "/api/tunnels/replace":
                old_name = str(body.get("name") or "").strip()
                tunnels = load_tunnels()
                idx = next((i for i, x in enumerate(tunnels) if x["name"] == old_name), None)
                if idx is None:
                    self._json(404, {"ok": False, "error": f"Туннель «{old_name}» не найден"})
                    return
                old_t = tunnels[idx]
                raw_new_name = str(body.get("new_name") or "").strip()
                target_name = _clean_tunnel_name(raw_new_name) if raw_new_name else old_name
                if not target_name:
                    self._json(400, {"ok": False, "error": "Некорректное новое имя туннеля"})
                    return
                if target_name != old_name and any(x["name"] == target_name for x in tunnels):
                    self._json(409, {"ok": False, "error": f"Имя «{target_name}» уже занято другим туннелем"})
                    return

                conf_text = str(body.get("conf") or "").strip()
                if conf_text:
                    new_t = parse_wg_conf(conf_text, target_name)
                    new_t["name"] = target_name
                    new_t["enabled"] = bool(body.get("enabled", old_t.get("enabled", True)))
                    note_val = body.get("note")
                    new_t["note"] = (str(note_val)[:120] if note_val is not None and str(note_val).strip() != "" else (old_t.get("note") or ""))
                else:
                    new_t = dict(old_t)
                    new_t["name"] = target_name
                    if body.get("server") is not None and str(body.get("server")).strip():
                        srv = str(body.get("server")).strip().strip("[]")
                        if any(ch.isspace() for ch in srv):
                            self._json(400, {"ok": False, "error": "Некорректный адрес Endpoint"})
                            return
                        new_t["server"] = srv
                    if body.get("port") is not None and str(body.get("port")).strip():
                        try:
                            port = int(str(body.get("port")).strip())
                        except ValueError:
                            self._json(400, {"ok": False, "error": "Порт должен быть числом"})
                            return
                        if not (1 <= port <= 65535):
                            self._json(400, {"ok": False, "error": "Порт вне диапазона 1..65535"})
                            return
                        new_t["port"] = port
                    if body.get("ip") is not None and str(body.get("ip")).strip():
                        ip_val = str(body.get("ip")).strip().split("/")[0].strip()
                        try:
                            ipaddress.IPv4Address(ip_val)
                        except ValueError:
                            self._json(400, {"ok": False, "error": f"Некорректный IPv4 туннеля: {ip_val!r}"})
                            return
                        new_t["ip"] = ip_val
                    if body.get("mtu") is not None and str(body.get("mtu")).strip():
                        try:
                            mtu = int(str(body.get("mtu")).strip())
                        except ValueError:
                            self._json(400, {"ok": False, "error": "MTU должен быть числом"})
                            return
                        new_t["mtu"] = max(1200, min(1420, mtu))
                    if body.get("note") is not None:
                        new_t["note"] = str(body.get("note"))[:120]
                    if body.get("enabled") is not None:
                        new_t["enabled"] = bool(body.get("enabled"))

                tunnels[idx] = new_t
                groups = load_groups()
                clients = load_clients()
                g_cnt = c_cnt = 0
                if target_name != old_name:
                    g_cnt, c_cnt = _rename_tunnel_refs(old_name, target_name, groups, clients)

                ok, msg = apply_config(tunnels=tunnels, groups=groups, clients=clients)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(tunnels)
                if target_name != old_name:
                    save_groups(groups)
                    save_clients(clients)
                _clear_ping_entries([old_name, target_name])
                extra = ""
                if target_name != old_name:
                    extra = f" Переименован: «{old_name}» → «{target_name}» (групп: {g_cnt}, клиентов: {c_cnt})."
                self._json(200, {"ok": True, "message": f"Туннель «{target_name}» обновлён.{extra} {msg}", "tunnel": safe_tunnel_view(new_t)})
                return

            if path == "/api/tunnels/batch_update":
                items = body.get("items")
                if not isinstance(items, list) or not items:
                    self._json(400, {"ok": False, "error": "Не переданы .conf файлы"})
                    return
                dry_run = bool(body.get("dry_run", True))
                add_missing = bool(body.get("add_missing", False))

                tunnels = load_tunnels()
                by_exact = {x["name"]: i for i, x in enumerate(tunnels)}
                by_lower = {x["name"].lower(): i for i, x in enumerate(tunnels)}

                matched = []
                unmatched = []
                errors = []
                updated_names = []
                added_names = []

                for it in items:
                    if not isinstance(it, dict):
                        continue
                    fname = str(it.get("filename") or "").strip()
                    stem = re.sub(r"\.(conf|txt)$", "", fname, flags=re.I)
                    req_name = str(it.get("name") or stem).strip()
                    conf_text = str(it.get("conf") or "")
                    try:
                        parsed = parse_wg_conf(conf_text, _clean_tunnel_name(req_name))
                    except Exception as e:
                        errors.append({"filename": fname or req_name, "error": str(e)})
                        continue

                    cand_keys = [parsed["name"], req_name, _clean_tunnel_name(req_name)]
                    idx = None
                    for ck in cand_keys:
                        if ck in by_exact:
                            idx = by_exact[ck]
                            break
                        if ck.lower() in by_lower:
                            idx = by_lower[ck.lower()]
                            break

                    if idx is not None:
                        old_t = tunnels[idx]
                        parsed["name"] = old_t["name"]
                        parsed["enabled"] = bool(old_t.get("enabled", True))
                        parsed["note"] = old_t.get("note") or ""
                        matched.append({
                            "name": old_t["name"],
                            "filename": fname,
                            "old_endpoint": f"{old_t.get('server')}:{old_t.get('port')}",
                            "new_endpoint": f"{parsed['server']}:{parsed['port']}",
                            "old_ip": old_t.get("ip"),
                            "new_ip": parsed["ip"],
                            "changed": (
                                old_t.get("server") != parsed["server"]
                                or int(old_t.get("port") or 0) != int(parsed["port"])
                                or old_t.get("ip") != parsed["ip"]
                                or old_t.get("private_key") != parsed["private_key"]
                                or old_t.get("public_key") != parsed["public_key"]
                                or old_t.get("awg") != parsed.get("awg")
                                or int(old_t.get("mtu") or 1324) != int(parsed["mtu"])
                            ),
                        })
                        if not dry_run:
                            tunnels[idx] = parsed
                            updated_names.append(old_t["name"])
                    else:
                        unmatched.append({
                            "name": parsed["name"],
                            "filename": fname,
                            "new_endpoint": f"{parsed['server']}:{parsed['port']}",
                            "new_ip": parsed["ip"],
                        })
                        if not dry_run and add_missing:
                            parsed["enabled"] = True
                            parsed["note"] = ""
                            tunnels.append(parsed)
                            by_exact[parsed["name"]] = len(tunnels) - 1
                            by_lower[parsed["name"].lower()] = len(tunnels) - 1
                            added_names.append(parsed["name"])

                if dry_run:
                    self._json(200, {"ok": True, "dry_run": True, "matched": matched, "unmatched": unmatched, "errors": errors})
                    return

                if not updated_names and not added_names:
                    self._json(400, {"ok": False, "error": "Нет ни одного туннеля для обновления", "matched": matched, "unmatched": unmatched, "errors": errors})
                    return

                ok, msg = apply_config(tunnels=tunnels)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(tunnels)
                _clear_ping_entries(updated_names + added_names)
                self._json(200, {
                    "ok": True,
                    "dry_run": False,
                    "updated": len(updated_names),
                    "added": len(added_names),
                    "matched": matched,
                    "unmatched": unmatched,
                    "errors": errors,
                    "message": f"Обновлено: {len(updated_names)}, добавлено: {len(added_names)}. {msg}",
                })
                return

            if path == "/api/tunnels/toggle":
                name = str(body.get("name") or "")
                enabled = bool(body.get("enabled", True))
                tunnels = load_tunnels()
                found = next((x for x in tunnels if x["name"] == name), None)
                if not found:
                    self._json(404, {"ok": False, "error": "Туннель не найден"})
                    return
                found["enabled"] = enabled
                if found.get("openflux"):
                    wan_helper_call({"action": "of_local_toggle", "name": name, "enabled": enabled}, timeout=20)
                ok, msg = apply_config(tunnels=tunnels)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(tunnels)
                self._json(200, {"ok": True, "message": msg})
                return

            if path == "/api/tunnels/toggle_all":
                enabled = bool(body.get("enabled", True))
                tunnels = load_tunnels()
                if not tunnels:
                    self._json(400, {"ok": False, "error": "Нет туннелей"})
                    return
                for x in tunnels:
                    x["enabled"] = enabled
                    if x.get("openflux"):
                        wan_helper_call({"action": "of_local_toggle", "name": x["name"], "enabled": enabled}, timeout=20)
                ok, msg = apply_config(tunnels=tunnels)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(tunnels)
                verb = "включены" if enabled else "переведены в резерв"
                self._json(200, {"ok": True, "enabled": enabled, "count": len(tunnels), "message": f"Все туннели ({len(tunnels)}) {verb}. {msg}"})
                return

            if path == "/api/tunnels/delete":
                name = str(body.get("name") or "")
                tunnels = load_tunnels()
                del_obj = next((x for x in tunnels if x["name"] == name), None)
                new_t = [x for x in tunnels if x["name"] != name]
                if del_obj is None:
                    try:
                        ov = wan_helper_call({"action": "of_overview"}, timeout=15)
                        if any(loc.get("name") == name for loc in (ov.get("locals") or [])):
                            wan_helper_call({"action": "of_local_delete", "name": name}, timeout=20)
                            self._json(200, {"ok": True, "message": f"Локальный клиент OpenFlux «{name}» удалён со шлюза."})
                            return
                    except ValueError as e:
                        self._json(400, {"ok": False, "error": str(e)})
                        return
                    self._json(404, {"ok": False, "error": "Туннель не найден"})
                    return
                groups = load_groups()
                for g in groups:
                    if name in (g.get("tunnels") or []):
                        g["tunnels"] = [x for x in g["tunnels"] if x != name]
                clients = load_clients()
                for c in clients:
                    if c.get("policy") == "tunnel" and c.get("target") == name:
                        c["policy"] = "default"
                        c["target"] = ""
                ok, msg = apply_config(tunnels=new_t, groups=groups, clients=clients)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(new_t)
                save_groups(groups)
                save_clients(clients)
                if del_obj.get("openflux"):
                    try:
                        wan_helper_call({"action": "of_local_delete", "name": name}, timeout=20)
                    except ValueError:
                        pass
                with PING_LOCK:
                    pings = load_pings()
                    if pings.pop(name, None) is not None:
                        save_pings(pings)
                self._json(200, {"ok": True, "message": f"Туннель «{name}» удалён. {msg}"})
                return

            if path == "/api/tunnels/ping":
                names = body.get("names")
                tunnels = load_tunnels()
                targets = [t["name"] for t in tunnels if (not names or t["name"] in names)]
                results: dict = {}
                lock = threading.Lock()
                threads = []
                ping_url = normalize_ping_url(str(body.get("url") or load_settings().get("ping_url") or ""))
                ts_label = time.strftime("%H:%M")
                ts_epoch = int(time.time())

                def probe(nm: str):
                    q = urllib.parse.urlencode({"url": ping_url, "timeout": "5000"})
                    st, res = mihomo_api("GET", f"/proxies/{urllib.parse.quote(nm, safe='')}/delay?{q}", timeout=7)
                    with lock:
                        if st == 200 and isinstance(res, dict) and "delay" in res:
                            results[nm] = {"alive": True, "delay": res["delay"], "ts": ts_label, "at": ts_epoch}
                        else:
                            results[nm] = {"alive": False, "delay": None, "ts": ts_label, "at": ts_epoch, "error": str(res)[:120]}

                for nm in targets:
                    th = threading.Thread(target=probe, args=(nm,), daemon=True)
                    th.start()
                    threads.append(th)
                for th in threads:
                    th.join(timeout=8)
                if results:
                    with PING_LOCK:
                        pings = load_pings()
                        pings.update(results)
                        save_pings(pings)
                self._json(200, {"ok": True, "ts": ts_label, "url": ping_url, "results": results})
                return

            if path == "/api/groups/save":
                new_groups = body.get("groups")
                if not isinstance(new_groups, list) or not new_groups:
                    self._json(400, {"ok": False, "error": "Список групп пуст"})
                    return
                allowed_modes = {"direct", "zapret", "strict", "fallback", "urltest", "balance"}
                cleaned = []
                seen_ids = set()
                seen_names = set()
                for g in new_groups:
                    gid = re.sub(r"[^a-z0-9_-]", "-", str(g.get("id") or "").lower()).strip("-")
                    gname = str(g.get("name") or "").strip()[:48]
                    mode = str(g.get("mode") or "fallback")
                    if not gid or not gname or "," in gname or mode not in allowed_modes or gid in seen_ids:
                        self._json(400, {"ok": False, "error": f"Некорректная или дублирующаяся группа (запятые запрещены): {gname!r}"})
                        return
                    if gname.lower() in seen_names:
                        self._json(400, {"ok": False, "error": f"Имя группы повторяется: «{gname}»"})
                        return
                    seen_ids.add(gid)
                    seen_names.add(gname.lower())
                    cleaned.append({
                        "id": gid,
                        "name": gname,
                        "mode": mode,
                        "strict": bool(g.get("strict", mode == "strict")),
                        "rules": [str(r) for r in (g.get("rules") or []) if RULE_NAME_RE.match(str(r))],
                        "tunnels": [str(t) for t in (g.get("tunnels") or [])],
                    })
                ok, msg = apply_config(groups=cleaned)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_groups(cleaned)
                closed = close_connections() if body.get("close_conns", True) else 0
                extra = f" Сброшено соединений: {closed}." if closed else ""
                self._json(200, {"ok": True, "closed": closed, "message": msg + extra})
                return

            if path == "/api/connections/close":
                src_ip = str(body.get("src_ip") or "").strip()
                closed = close_connections(src_ip)
                who = f" для {src_ip}" if src_ip else ""
                self._json(200, {"ok": True, "closed": closed, "message": f"Сброшено старых соединений{who}: {closed}"})
                return

            if path == "/api/rules/create":
                rname = sanitize_slug(body.get("name") or "")
                if not rname or not RULE_NAME_RE.match(rname):
                    self._json(400, {"ok": False, "error": "Имя списка: латиница, цифры, - и _ (1–48 символов)"})
                    return
                target = RULES_DIR / f"{rname}.yaml"
                if target.exists():
                    self._json(409, {"ok": False, "error": f"Список «{rname}» уже существует"})
                    return
                entries = write_rule_entries(rname, collect_rule_entries_from_body(body))
                ok, msg = apply_config()
                if not ok:
                    try:
                        target.unlink()
                    except OSError:
                        pass
                    self._json(400, {"ok": False, "error": msg})
                    return
                self._json(200, {"ok": True, "name": rname, "count": len(entries), "message": f"Список «{rname}» создан ({len(entries)}). {msg}"})
                return

            if path == "/api/rules/rename":
                old_name = str(body.get("old_name") or "").strip()
                new_name = sanitize_slug(body.get("new_name") or "")
                if not RULE_NAME_RE.match(old_name) or not RULE_NAME_RE.match(new_name):
                    self._json(400, {"ok": False, "error": "Имя списка: латиница, цифры, - и _ (1–48 символов)"})
                    return
                old_p = RULES_DIR / f"{old_name}.yaml"
                new_p = RULES_DIR / f"{new_name}.yaml"
                if not old_p.is_file():
                    self._json(404, {"ok": False, "error": f"Список «{old_name}» не найден"})
                    return
                if old_name == new_name:
                    self._json(200, {"ok": True, "name": new_name, "message": "Имя не изменилось"})
                    return
                if new_p.exists():
                    self._json(409, {"ok": False, "error": f"Список «{new_name}» уже существует"})
                    return
                groups = load_groups()
                for g in groups:
                    g["rules"] = [new_name if r == old_name else r for r in (g.get("rules") or [])]
                os.replace(old_p, new_p)
                ok, msg = apply_config(groups=groups)
                if not ok:
                    os.replace(new_p, old_p)
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_groups(groups)
                self._json(200, {"ok": True, "old_name": old_name, "name": new_name, "message": f"Переименован: {old_name} → {new_name}. {msg}"})
                return

            if path == "/api/rules/delete":
                rname = str(body.get("name") or "").strip()
                if not RULE_NAME_RE.match(rname):
                    self._json(400, {"ok": False, "error": "Некорректное имя списка"})
                    return
                p = RULES_DIR / f"{rname}.yaml"
                if not p.is_file():
                    self._json(404, {"ok": False, "error": f"Список «{rname}» не найден"})
                    return
                backup_txt = p.read_text(encoding="utf-8")
                groups = load_groups()
                for g in groups:
                    g["rules"] = [r for r in (g.get("rules") or []) if r != rname]
                p.unlink()
                ok, msg = apply_config(groups=groups)
                if not ok:
                    p.write_text(backup_txt, encoding="utf-8")
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_groups(groups)
                self._json(200, {"ok": True, "name": rname, "message": f"Список «{rname}» удалён. {msg}"})
                return

            if path == "/api/rules/save":
                rname = str(body.get("name") or "").strip()
                prev = (RULES_DIR / f"{rname}.yaml").read_text(encoding="utf-8") if (RULES_DIR / f"{rname}.yaml").is_file() else None
                entries = write_rule_entries(rname, collect_rule_entries_from_body(body))
                ok, msg = apply_config()
                if not ok:
                    if prev is not None:
                        (RULES_DIR / f"{rname}.yaml").write_text(prev, encoding="utf-8")
                    self._json(400, {"ok": False, "error": msg})
                    return
                self._json(200, {"ok": True, "name": rname, "count": len(entries), "message": f"Сохранено записей: {len(entries)}. {msg}"})
                return

            if path == "/api/clients/save":
                ip_norm = normalize_client_ip(body.get("ip") or "")
                old_ip = str(body.get("old_ip") or "").strip()
                name = str(body.get("name") or "").strip()[:48]
                policy = str(body.get("policy") or "default").strip()
                target = str(body.get("target") or "").strip()
                note = str(body.get("note") or "").strip()[:120]
                if policy not in ("default", "direct", "group", "tunnel", "reject"):
                    self._json(400, {"ok": False, "error": f"Неизвестная политика: {policy}"})
                    return
                if policy == "group":
                    gnames = {g["name"] for g in load_groups()}
                    if target not in gnames:
                        self._json(400, {"ok": False, "error": f"Группа не найдена: {target!r}"})
                        return
                elif policy == "tunnel":
                    tnames = {t["name"] for t in load_tunnels() if t.get("enabled", True)}
                    if target not in tnames:
                        self._json(400, {"ok": False, "error": f"Включённый туннель не найден: {target!r}"})
                        return
                else:
                    target = ""

                clients = load_clients()
                if old_ip and old_ip != ip_norm:
                    clients = [c for c in clients if c.get("ip") != old_ip]
                entry = {"ip": ip_norm, "name": name, "policy": policy, "target": target, "note": note}
                idx = next((i for i, c in enumerate(clients) if c.get("ip") == ip_norm), None)
                if idx is None:
                    clients.append(entry)
                else:
                    clients[idx] = entry
                ok, msg = apply_config(clients=clients)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_clients(clients)
                closed = close_connections(ip_norm)
                extra = f" Сброшено старых соед.: {closed}." if closed else ""
                self._json(200, {"ok": True, "client": entry, "closed": closed, "message": f"Клиент «{name or ip_norm}» сохранён. {msg}{extra}"})
                return

            if path == "/api/clients/delete":
                ip_norm = normalize_client_ip(body.get("ip") or "")
                clients = load_clients()
                new_c = [c for c in clients if c.get("ip") != ip_norm]
                if len(new_c) == len(clients):
                    self._json(404, {"ok": False, "error": f"Клиент «{ip_norm}» не найден"})
                    return
                ok, msg = apply_config(clients=new_c)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_clients(new_c)
                closed = close_connections(ip_norm)
                extra = f" Сброшено старых соед.: {closed}." if closed else ""
                self._json(200, {"ok": True, "closed": closed, "message": f"Карточка клиента «{ip_norm}» удалена. {msg}{extra}"})
                return

            if path == "/api/settings/save":
                cur_s = load_settings()
                ru_direct = bool(body["ru_direct"]) if "ru_direct" in body else cur_s["ru_direct"]
                mt = (str(body.get("match_target") or "DIRECT").strip() or "DIRECT") if "match_target" in body else cur_s["match_target"]
                ping_url = normalize_ping_url(str(body.get("ping_url") or "")) if "ping_url" in body else cur_s["ping_url"]
                gnames = {g["name"] for g in load_groups()}
                if mt not in ("DIRECT", "REJECT") and mt not in gnames:
                    self._json(400, {"ok": False, "error": f"Неизвестная цель MATCH: {mt!r}"})
                    return
                new_s = {"ru_direct": ru_direct, "match_target": mt, "ping_url": ping_url}
                ok, msg = apply_config(settings=new_s)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_settings(new_s)
                closed = close_connections() if body.get("close_conns", False) else 0
                extra = f" Сброшено соед.: {closed}." if closed else ""
                self._json(200, {"ok": True, "settings": new_s, "closed": closed, "message": msg + extra})
                return

            if path == "/api/wan/alt/route":
                rm = str(body.get("route_mode") or "").strip().lower()
                res = wan_helper_call({"action": "set_wan_alt_route_mode", "route_mode": rm}, timeout=15.0)
                labels = {
                    "auto": "Резервный канал включён (авто-переключение при падении ppp0, metric 300)",
                    "primary": "Трафик переведён через резервный канал (metric 20)",
                    "off": "Резервный канал отключён (маршрут снят)",
                }
                self._json(200, {"ok": True, "alt": res, "message": labels.get(rm, "OK")})
                return

            if path == "/api/wan/alt/mode":
                mode = str(body.get("mode") or "").strip().lower()
                res = wan_helper_call({"action": "set_wan_port_mode", "mode": mode}, timeout=35.0)
                wan = get_wan_status()
                self._json(200, {
                    "ok": True,
                    "alt": res,
                    "runtime": wan.get("ppp") or {},
                    "message": "Порт переведён в полевой DHCP (wan_alt)" if mode == "dhcp_field" else "Порт возвращён в домашний PPPoE (pppoe-rt)",
                })
                return

            if path == "/api/wan/save":
                raw_cfg = body.get("config") if isinstance(body.get("config"), dict) else body
                if not isinstance(raw_cfg, dict):
                    raise ValueError("Некорректные данные WAN")
                cfg = dict(raw_cfg)
                if body.get("force_restart"):
                    cfg["force_restart"] = True
                res = wan_helper_call({"action": "save", "config": cfg}, timeout=65)
                wan = get_wan_status()
                self._json(200, {
                    "ok": True,
                    "changed": bool(res.get("changed")),
                    "restarted": bool(res.get("restarted")),
                    "backup": res.get("backup", ""),
                    "message": res.get("message", ""),
                    "config": res.get("config") or get_wan_config_view(False).get("config") or {},
                    "runtime": wan.get("ppp") or {},
                })
                return

            if path == "/api/dns/save":
                raw_cfg = body.get("config") if isinstance(body.get("config"), dict) else body
                if not isinstance(raw_cfg, dict):
                    raise ValueError("Некорректные данные DNS")
                cfg = {
                    "dnsmasq": raw_cfg.get("dnsmasq") if isinstance(raw_cfg.get("dnsmasq"), dict) else {},
                    "dnscrypt": raw_cfg.get("dnscrypt") if isinstance(raw_cfg.get("dnscrypt"), dict) else {},
                }
                if "servers" in raw_cfg:
                    cfg["servers"] = raw_cfg.get("servers")
                if body.get("force_restart"):
                    cfg["force_restart"] = True
                res = wan_helper_call({"action": "save_dns_config", "config": cfg}, timeout=65)
                self._json(200, {
                    "ok": True,
                    "changed": bool(res.get("changed")),
                    "restarted": bool(res.get("restarted")),
                    "backup": res.get("backup", ""),
                    "message": res.get("message", ""),
                    "dns": res.get("dns") or {},
                })
                return

            if path == "/api/openflux/server/save":
                res = wan_helper_call({"action": "of_server_save", **body}, timeout=60)
                self._json(200, res)
                return

            if path == "/api/openflux/server/delete":
                res = wan_helper_call({"action": "of_server_delete", **body}, timeout=20)
                self._json(200, res)
                return

            if path == "/api/openflux/vps/scan":
                res = wan_helper_call({"action": "of_vps_scan", **body}, timeout=45)
                self._json(200, res)
                return

            if path == "/api/openflux/vps/create":
                res = wan_helper_call({"action": "of_vps_create", **body}, timeout=120)
                self._json(200, res)
                return

            if path == "/api/openflux/vps/transports":
                res = wan_helper_call({"action": "of_vps_set_transports", **body}, timeout=60)
                self._json(200, res)
                return

            if path == "/api/openflux/vps/remove":
                res = wan_helper_call({"action": "of_vps_remove", **body}, timeout=45)
                self._json(200, res)
                return

            if path == "/api/openflux/local/connect":
                res = wan_helper_call({"action": "of_local_install", **body}, timeout=60)
                loc = res["local"]
                tunnels = load_tunnels()
                existing = next((t for t in tunnels if t["name"] == loc["name"]), None)
                entry = {
                    "name": loc["name"],
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": int(loc["port"]),
                    "ip": loc.get("remote_ip") or "127.0.0.1",
                    "udp": True,
                    "enabled": True,
                    "openflux": True,
                    "note": loc.get("note") or "OpenFlux",
                }
                if existing is not None:
                    existing.update(entry)
                else:
                    tunnels.append(entry)
                groups = load_groups()
                of_g = next((g for g in groups if g.get("id") == "openflux-nl"), None)
                if of_g is not None and loc["name"] not in (of_g.get("tunnels") or []):
                    of_g["tunnels"] = list(of_g.get("tunnels") or []) + [loc["name"]]
                ok, msg = apply_config(tunnels=tunnels, groups=groups)
                if not ok:
                    self._json(400, {"ok": False, "error": msg})
                    return
                save_tunnels(tunnels)
                save_groups(groups)
                self._json(200, {"ok": True, "local": loc, "tunnel": safe_tunnel_view(entry), "message": f"Нода «{loc['name']}» (:{loc['port']}) подключена к Mihomo. {msg}"})
                return

            if path == "/api/openflux/qr":
                res = wan_helper_call({"action": "of_qr_svg", "text": body.get("text") or ""}, timeout=10)
                self._json(200, res)
                return

            if path == "/api/openflux/rooms/create":
                res = wan_helper_call({"action": "of_rooms_create", **body}, timeout=45)
                self._json(200, res)
                return

            if path == "/api/openflux/cookies/save":
                res = wan_helper_call({"action": "of_cookies_save", **body}, timeout=20)
                self._json(200, res)
                return

            if path == "/api/openflux/carrier/create":
                res = wan_helper_call({"action": "of_carrier_create", **body}, timeout=60)
                self._json(200, res)
                return

            if path == "/api/openflux/vps/cookies":
                res = wan_helper_call({"action": "of_vps_set_cookies", **body}, timeout=45)
                self._json(200, res)
                return

            if path == "/api/dhcp/pin":
                mac = normalize_mac(body.get("mac") or "")
                old_mac_raw = str(body.get("old_mac") or "").strip()
                old_mac = normalize_mac(old_mac_raw) if old_mac_raw else ""
                ip_s = str(body.get("ip") or "").strip()
                name = str(body.get("name") or "").strip()[:48]
                note = str(body.get("note") or "").strip()[:120]
                dns_s = normalize_dns_list(str(body.get("dns") or ""))
                try:
                    ip_obj = ipaddress.IPv4Address(ip_s)
                except ValueError:
                    raise ValueError(f"Некорректный IPv4: {ip_s!r}")
                lan_hosts = list(LAN_NET_1.hosts())
                router_guess = str(lan_hosts[0]) if lan_hosts else ""
                if ip_obj not in LAN_NET_1 or ip_obj in (LAN_NET_1.network_address, LAN_NET_1.broadcast_address) or (router_guess and str(ip_obj) == router_guess and router_guess != PROTECTED_IP):
                    raise ValueError(f"Фиксация в dnsmasq доступна только для диапазона {LAN_NET_1}")
                if ip_s == PROTECTED_IP and PROTECTED_MAC and mac != PROTECTED_MAC:
                    raise ValueError(f"Адрес {PROTECTED_IP} зарезервирован за шлюзом {GATEWAY_NAME}")

                prev_ts = load_dhcp_sync_status().get("ts", "")
                rows = load_dhcp_reservations()
                for r in rows:
                    rmac = str(r.get("mac") or "").lower()
                    rip = str(r.get("ip") or "")
                    if rmac in (mac, old_mac):
                        continue
                    if rip == ip_s:
                        raise ValueError(f"IP {ip_s} уже закреплён за MAC {rmac}")
                rows = [r for r in rows if str(r.get("mac") or "").lower() not in (mac, old_mac)]
                entry = {"mac": mac, "ip": ip_s, "name": name, "note": note}
                if dns_s:
                    entry["dns"] = dns_s
                rows.append(entry)
                rows.sort(key=lambda r: tuple(int(o) for o in r["ip"].split(".")))
                save_dhcp_reservations(rows)

                if name:
                    names = load_device_names()
                    names[mac] = name
                    save_device_names(names)

                sync_st = wait_dhcp_sync(prev_ts, 3.5)
                if not sync_st.get("ok", True):
                    self._json(500, {"ok": False, "error": f"Сохранено в JSON, но dnsmasq: {sync_st.get('error')}"})
                    return
                self._json(200, {
                    "ok": True,
                    "sync_status": sync_st,
                    "message": f"Закреплено: {name or mac} → {ip_s}" + (f" (DNS: {dns_s})" if dns_s else "") + " (dnsmasq обновлён)",
                })
                return

            if path == "/api/dhcp/unpin":
                mac = normalize_mac(body.get("mac") or "")
                ip_s = str(body.get("ip") or "").strip()
                if (PROTECTED_MAC and mac == PROTECTED_MAC) or ip_s == PROTECTED_IP:
                    raise ValueError(f"Нельзя открепить адрес самого шлюза {PROTECTED_IP} ({GATEWAY_NAME})")
                prev_ts = load_dhcp_sync_status().get("ts", "")
                rows = load_dhcp_reservations()
                new_rows = [r for r in rows if not (str(r.get("mac") or "").lower() == mac and (not ip_s or str(r.get("ip") or "") == ip_s))]
                if len(new_rows) == len(rows):
                    self._json(404, {"ok": False, "error": f"Привязка для MAC {mac} не найдена"})
                    return
                save_dhcp_reservations(new_rows)
                sync_st = wait_dhcp_sync(prev_ts, 3.5)
                if not sync_st.get("ok", True):
                    self._json(500, {"ok": False, "error": f"Ошибка dnsmasq: {sync_st.get('error')}"})
                    return
                self._json(200, {"ok": True, "sync_status": sync_st, "message": f"Привязка MAC {mac} снята (dnsmasq обновлён)"})
                return

            if path == "/api/devices/rename":
                mac = normalize_mac(body.get("mac") or "")
                if "name" in body:
                    name = str(body.get("name") or "").strip()[:48]
                    names = load_device_names()
                    if name:
                        names[mac] = name
                    else:
                        names.pop(mac, None)
                    save_device_names(names)
                    rows = load_dhcp_reservations()
                    changed = False
                    for r in rows:
                        if str(r.get("mac") or "").lower() == mac:
                            r["name"] = name
                            changed = True
                    if changed:
                        save_dhcp_reservations(rows)
                else:
                    name = load_device_names().get(mac, "")
                if "conn_override" in body:
                    ovr = str(body.get("conn_override") or "").strip().lower()
                    if ovr not in ("", "auto", "lan", "wifi"):
                        raise ValueError("Недопустимый тип подключения (ожидается auto/lan/wifi)")
                    if ovr == "auto":
                        ovr = ""
                    with HINTS_LOCK:
                        hints = load_device_hints()
                        rec = dict(hints.get(mac) or {})
                        if ovr:
                            rec["conn_override"] = ovr
                        else:
                            rec.pop("conn_override", None)
                        if rec:
                            hints[mac] = rec
                        else:
                            hints.pop(mac, None)
                        save_device_hints(hints)
                self._json(200, {"ok": True, "mac": mac, "name": name, "message": f"Параметры обновлены: {name or mac}"})
                return

            if path == "/api/apply":
                ok, msg = apply_config()
                self._json(200 if ok else 400, {"ok": ok, "message" if ok else "error": msg})
                return

            self._json(404, {"ok": False, "error": "Not found"})
        except ValueError as e:
            self._json(400, {"ok": False, "error": str(e)})
        except Exception as e:
            self._json(500, {"ok": False, "error": f"{type(e).__name__}: {e}"})


def main():
    ensure_state()
    srv = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
