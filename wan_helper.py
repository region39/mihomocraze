#!/usr/bin/env python3
"""Privileged helper for mihomo-panel WAN/PPPoE/DNS/OpenFlux settings.

Listens on a Unix socket (/var/lib/mihomo/wan-helper.sock, root:mihomo 0660).
The mihomo-panel web process runs as unprivileged `mihomo`; this helper performs
the few root-only operations: read/write /etc/ppp/peers/rt and
/etc/ppp/chap-secrets, backups, and restart/wait/rollback of pppoe-rt.
"""
from __future__ import annotations

import base64
import grp
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
import traceback
from pathlib import Path

import openflux_helper

SOCK_PATH = Path(os.environ.get("MC_WAN_HELPER_SOCKET", "/var/lib/mihomo/wan-helper.sock"))
PEERS_PATH = Path(os.environ.get("MC_PPP_PEERS", "/etc/ppp/peers/rt"))
CHAP_PATH = Path(os.environ.get("MC_PPP_CHAP_SECRETS", "/etc/ppp/chap-secrets"))
HOOK_PATH = Path(os.environ.get("MC_PPP_HOOK", "/etc/ppp/ip-up.d/99-rt-default"))
BACKUP_ROOT = Path(os.environ.get("MC_WAN_BACKUP_DIR", "/var/lib/mihomo/wan-backups"))
DNSMASQ_HUB = Path(os.environ.get("MC_DNSMASQ_HUB_CONF", "/etc/dnsmasq.d/hub19.conf"))
DNSMASQ_DHCP = Path(os.environ.get("MC_DNSMASQ_DHCP_CONF", "/etc/dnsmasq.d/lan-dhcp.conf"))
DNSCRYPT_TOML = Path(os.environ.get("MC_DNSCRYPT_TOML", "/etc/dnscrypt-proxy/dnscrypt-proxy.toml"))
DNS_BACKUP_ROOT = Path(os.environ.get("MC_DNS_BACKUP_DIR", "/var/lib/mihomo/dns-backups"))
DNS_SERVERS_FILE = Path(os.environ.get("MC_DNS_SERVERS_FILE", "/var/lib/mihomo/dns-servers.json"))
DOH_PROVIDERS = {
    "cloudflare": {
        "ips": ("1.1.1.1", "1.0.0.1"),
        "canonical": "1.1.1.1",
        "hostname": "cloudflare-dns.com",
        "path": "/dns-query",
        "label": "Cloudflare",
    },
    "quad9": {
        "ips": ("9.9.9.9", "149.112.112.112"),
        "canonical": "9.9.9.9",
        "hostname": "dns.quad9.net",
        "path": "/dns-query",
        "label": "Quad9",
    },
    "google": {
        "ips": ("8.8.8.8", "8.8.4.4"),
        "canonical": "8.8.8.8",
        "hostname": "dns.google",
        "path": "/dns-query",
        "label": "Google",
    },
}
IP_TO_DOH = {
    ip: (name, info)
    for name, info in DOH_PROVIDERS.items()
    for ip in info["ips"]
}
PHYS_IF = os.environ.get("MC_WAN_PHYS_IFACE", "eth0")
PPP_IF = os.environ.get("MC_PPP_IFACE", "ppp0")
PPP_SERVICE = os.environ.get("MC_PPP_SERVICE", "pppoe-rt")
WAN_ALT_CTL = os.environ.get("MC_WAN_ALT_CTL", "/usr/local/sbin/wan-alt-ctl.sh")
EXTRA_LOCK = threading.Lock()

FLAG_MAP = {
    "defaultroute": "defaultroute",
    "replacedefaultroute": "replacedefaultroute",
    "noipdefault": "noipdefault",
    "noccp": "noccp",
    "persist": "persist",
    "hide-password": "hide_password",
    "usepeerdns": "usepeerdns",
    "noauth": "noauth",
}
SINGLE_KEYS = (
    "user",
    "mtu",
    "mru",
    "rp_pppoe_service",
    "rp_pppoe_ac",
    "lcp-echo-interval",
    "lcp-echo-failure",
    "holdoff",
    "maxfail",
)
USER_RE = re.compile(r"^[A-Za-z0-9@._:+-]{1,64}$")
OPT_RE = re.compile(r"^[A-Za-z0-9@._:+-]{0,64}$")


def run_cmd(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as e:
        return 1, "", str(e)


def read_sys(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return default


def tokenize_line(line: str) -> list[str]:
    """Shell-like tokenizer for pppd config / secrets lines (no expansions)."""
    out: list[str] = []
    cur: list[str] = []
    in_q = False
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if in_q:
            if c == "\\" and i + 1 < n:
                cur.append(line[i + 1])
                i += 2
                continue
            if c == '"':
                in_q = False
                i += 1
                continue
            cur.append(c)
            i += 1
            continue
        if c == '"':
            in_q = True
            i += 1
            continue
        if c == "#":
            break
        if c.isspace():
            if cur:
                out.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    if cur:
        out.append("".join(cur))
    return out


def _parse_int(raw: str, default: int) -> int:
    try:
        return int(str(raw).strip())
    except Exception:
        return default


def parse_peers(text: str) -> dict:
    cfg = {
        "username": "",
        "mtu": 1400,
        "mru": 1400,
        "service": "",
        "concentrator": "",
        "auth_mode": "auto",
        "flags": {
            "defaultroute": False,
            "replacedefaultroute": False,
            "noipdefault": False,
            "noccp": False,
            "persist": False,
            "hide_password": False,
            "usepeerdns": False,
            "noauth": False,
        },
        "lcp_echo_interval": 0,
        "lcp_echo_failure": 10,
        "holdoff": 0,
        "maxfail": 0,
        "refuse": [],
    }
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        toks = tokenize_line(s)
        if not toks:
            continue
        k = toks[0]
        v = toks[1] if len(toks) > 1 else ""
        if k == "user":
            cfg["username"] = v
        elif k == "mtu":
            cfg["mtu"] = _parse_int(v, cfg["mtu"])
        elif k == "mru":
            cfg["mru"] = _parse_int(v, cfg["mru"])
        elif k in ("rp_pppoe_service", "rp_pppoe_ac"):
            cfg["service" if k == "rp_pppoe_service" else "concentrator"] = v
        elif k == "lcp-echo-interval":
            cfg["lcp_echo_interval"] = _parse_int(v, cfg["lcp_echo_interval"])
        elif k == "lcp-echo-failure":
            cfg["lcp_echo_failure"] = _parse_int(v, cfg["lcp_echo_failure"])
        elif k == "holdoff":
            cfg["holdoff"] = _parse_int(v, cfg["holdoff"])
        elif k == "maxfail":
            cfg["maxfail"] = _parse_int(v, cfg["maxfail"])
        elif k in FLAG_MAP:
            cfg["flags"][FLAG_MAP[k]] = True
        elif k in ("refuse-pap", "refuse-chap", "refuse-mschap", "refuse-mschap-v2", "refuse-eap"):
            cfg["refuse"].append(k)
    if cfg["refuse"]:
        if "refuse-pap" in cfg["refuse"] and "refuse-chap" not in cfg["refuse"]:
            cfg["auth_mode"] = "chap"
        elif "refuse-chap" in cfg["refuse"] and "refuse-pap" not in cfg["refuse"]:
            cfg["auth_mode"] = "pap"
        else:
            cfg["auth_mode"] = "restricted"
    return cfg


def parse_chap_password(text: str, username: str) -> tuple[str, str]:
    """Returns (password, effective_username)."""
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        toks = tokenize_line(s)
        if len(toks) >= 3 and toks[0] == username:
            return toks[2], toks[0]
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        toks = tokenize_line(s)
        if len(toks) >= 3 and toks[1] == "*":
            return toks[2], toks[0]
    return "", ""


def build_peers_text(old_text: str, cfg: dict) -> tuple[str, bool]:
    username = str(cfg.get("username") or "").strip()
    if not USER_RE.match(username):
        raise ValueError("Имя пользователя: 1–64 символа [A-Za-z0-9@._:+-]")
    mtu = int(cfg.get("mtu") or 0)
    mru = int(cfg.get("mru") or 0)
    if not (576 <= mtu <= 1500):
        raise ValueError("MTU должен быть в диапазоне 576–1500")
    if not (576 <= mru <= 1500):
        raise ValueError("MRU должен быть в диапазоне 576–1500")
    service = str(cfg.get("service") or "").strip()
    concentrator = str(cfg.get("concentrator") or "").strip()
    if not OPT_RE.match(service):
        raise ValueError("Имя сервиса: до 64 символов [A-Za-z0-9@._:+-] или пусто")
    if not OPT_RE.match(concentrator):
        raise ValueError("Имя концентратора: до 64 символов [A-Za-z0-9@._:+-] или пусто")
    le_int = int(cfg.get("lcp_echo_interval") if cfg.get("lcp_echo_interval") is not None else 20)
    le_fail = int(cfg.get("lcp_echo_failure") if cfg.get("lcp_echo_failure") is not None else 4)
    holdoff = int(cfg.get("holdoff") if cfg.get("holdoff") is not None else 10)
    maxfail = int(cfg.get("maxfail") if cfg.get("maxfail") is not None else 0)
    if not (0 <= le_int <= 3600):
        raise ValueError("lcp-echo-interval: 0–3600")
    if not (1 <= le_fail <= 100):
        raise ValueError("lcp-echo-failure: 1–100")
    if not (0 <= holdoff <= 600):
        raise ValueError("holdoff: 0–600")
    if not (0 <= maxfail <= 100):
        raise ValueError("maxfail: 0–100")
    flags_in = cfg.get("flags") if isinstance(cfg.get("flags"), dict) else {}
    flags = {k: bool(flags_in.get(k, False)) for k in (
        "defaultroute", "replacedefaultroute", "noipdefault", "noccp",
        "persist", "hide_password", "usepeerdns", "noauth",
    )}
    desired: dict[str, str] = {
        "user": f'user "{username}"',
        "mtu": f"mtu {mtu}",
        "mru": f"mru {mru}",
        "lcp-echo-interval": f"lcp-echo-interval {le_int}",
        "lcp-echo-failure": f"lcp-echo-failure {le_fail}",
        "holdoff": f"holdoff {holdoff}",
        "maxfail": f"maxfail {maxfail}",
    }
    if service:
        desired["rp_pppoe_service"] = f'rp_pppoe_service "{service}"'
    if concentrator:
        desired["rp_pppoe_ac"] = f'rp_pppoe_ac "{concentrator}"'
    desired_flags: dict[str, bool] = dict(flags)
    flag_line_by_key = {v: k for k, v in FLAG_MAP.items()}
    out: list[str] = []
    seen_flags: set[str] = set()
    for raw in old_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            out.append(raw)
            continue
        toks = tokenize_line(s)
        if not toks:
            out.append(raw)
            continue
        k = toks[0]
        if k in SINGLE_KEYS:
            if k in desired:
                out.append(desired.pop(k))
            continue
        if k in FLAG_MAP:
            fkey = FLAG_MAP[k]
            if fkey in seen_flags:
                continue
            seen_flags.add(fkey)
            if desired_flags.get(fkey):
                out.append(k)
            continue
        out.append(raw)
    for key in ("user", "mtu", "mru", "rp_pppoe_service", "rp_pppoe_ac",
                "lcp-echo-interval", "lcp-echo-failure", "holdoff", "maxfail"):
        if key in desired:
            out.append(desired[key])
    for k in FLAG_MAP:
        fkey = FLAG_MAP[k]
        if desired_flags.get(fkey) and fkey not in seen_flags:
            out.append(k)
    new_text = "\n".join(out).rstrip("\n") + "\n"
    if not re.search(r"(?m)^\s*plugin\s+rp-pppoe\.so\s*$", new_text):
        raise ValueError("В /etc/ppp/peers/rt отсутствует plugin rp-pppoe.so — отказываюсь править")
    if PHYS_IF not in new_text:
        raise ValueError(f"В /etc/ppp/peers/rt отсутствует интерфейс {PHYS_IF} — отказываюсь править")
    return new_text, (new_text != old_text)


def build_chap_text(old_text: str, old_user: str, cfg: dict) -> tuple[str, bool]:
    new_user = str(cfg.get("username") or "").strip()
    if not USER_RE.match(new_user):
        raise ValueError("Имя пользователя: 1–64 символа [A-Za-z0-9@._:+-]")
    pw_in = cfg.get("password")
    pw_in = str(pw_in).strip() if pw_in is not None else ""
    if pw_in:
        if not (1 <= len(pw_in) <= 128):
            raise ValueError("Пароль: 1–128 символов")
        if any(ord(c) < 32 or ord(c) > 126 for c in pw_in) or '"' in pw_in or "\\" in pw_in:
            raise ValueError('Пароль: только печатные ASCII без символов " и \\')
    old_pw, _ = parse_chap_password(old_text, old_user)
    pw = pw_in or old_pw
    if not pw:
        raise ValueError("Не найден текущий пароль в chap-secrets — укажи пароль явно")
    replaced = False
    out: list[str] = []
    for raw in old_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            out.append(raw)
            continue
        toks = tokenize_line(s)
        if len(toks) >= 3 and (toks[0] == old_user or toks[0] == new_user):
            if not replaced:
                out.append(f'"{new_user}"\t*\t"{pw}"\t*')
                replaced = True
            continue
        out.append(raw)
    if not replaced:
        out.append(f'"{new_user}"\t*\t"{pw}"\t*')
    new_text = "\n".join(out).rstrip("\n") + "\n"
    return new_text, (new_text != old_text)


def read_dns_info() -> dict:
    dnsmasq_addr = "127.0.0.1:53"
    dnscrypt_addr = "127.0.0.1:5053"
    servers: list[str] = []
    try:
        t = Path("/etc/dnscrypt-proxy/dnscrypt-proxy.toml").read_text(encoding="utf-8", errors="replace")
        m = re.search(r"listen_addresses\s*=\s*\[([^\]]*)\]", t)
        if m:
            addrs = re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))
            if addrs:
                dnscrypt_addr = addrs[0]
        m2 = re.search(r"server_names\s*=\s*\[([^\]]*)\]", t)
        if m2:
            servers = re.findall(r"['\"]([^'\"]+)['\"]", m2.group(1))
    except Exception:
        pass
    return {
        "dnsmasq": dnsmasq_addr,
        "dnscrypt": dnscrypt_addr,
        "doh_servers": servers,
    }


def get_config(include_password: bool = False) -> dict:
    peers_text = PEERS_PATH.read_text(encoding="utf-8", errors="replace") if PEERS_PATH.is_file() else ""
    chap_text = CHAP_PATH.read_text(encoding="utf-8", errors="replace") if CHAP_PATH.is_file() else ""
    cfg = parse_peers(peers_text)
    password, chap_user = parse_chap_password(chap_text, cfg["username"])
    if not cfg["username"] and chap_user:
        cfg["username"] = chap_user
    mac = read_sys(f"/sys/class/net/{PHYS_IF}/address", "")
    phys_mtu = _parse_int(read_sys(f"/sys/class/net/{PHYS_IF}/mtu", "1500"), 1500)
    speed_raw = read_sys(f"/sys/class/net/{PHYS_IF}/speed", "")
    try:
        speed = int(speed_raw)
    except Exception:
        speed = 0
    hostname = socket.gethostname()
    ppp6 = run_cmd(["ip", "-6", "-o", "addr", "show", PPP_IF])[1]
    ipv6_used = bool(ppp6.strip())
    dns = read_dns_info()
    out = {
        "username": cfg["username"],
        "password_set": bool(password),
        "mtu": cfg["mtu"],
        "mru": cfg["mru"],
        "service": cfg["service"],
        "concentrator": cfg["concentrator"],
        "auth_mode": cfg["auth_mode"],
        "flags": cfg["flags"],
        "lcp_echo_interval": cfg["lcp_echo_interval"],
        "lcp_echo_failure": cfg["lcp_echo_failure"],
        "holdoff": cfg["holdoff"],
        "maxfail": cfg["maxfail"],
        "device_name": hostname,
        "phys_iface": PHYS_IF,
        "mac": mac,
        "phys_mtu": phys_mtu,
        "phys_speed_mbps": speed,
        "ipv6_mode": "used" if ipv6_used else "not_used",
        "ipv4_mode": "auto",
        "proto": "pppoe",
        "dns_local": dns,
        "paths": {
            "peers": str(PEERS_PATH),
            "chap_secrets": str(CHAP_PATH),
            "hook": str(HOOK_PATH),
            "service": PPP_SERVICE,
        },
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(PEERS_PATH.stat().st_mtime)) if PEERS_PATH.is_file() else "",
    }
    if include_password:
        out["password"] = password
    return out


def ppp_is_up() -> bool:
    _, out, _ = run_cmd(["ip", "-4", "-o", "addr", "show", PPP_IF])
    return bool(re.search(r"\binet\s+[0-9.]+", out))


def wait_ppp_up(timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if ppp_is_up():
            return True
        time.sleep(0.5)
    return False


def _atomic_write(path: Path, text: str, mode: int, uid: int, gid: int) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    data = text.encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.chown(tmp, uid, gid)
    os.replace(tmp, path)


def _backup_files() -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    bdir = BACKUP_ROOT / stamp
    suffix = 1
    while bdir.exists():
        bdir = BACKUP_ROOT / f"{stamp}-{suffix}"
        suffix += 1
    bdir.mkdir(parents=True, mode=0o700)
    os.chmod(BACKUP_ROOT, 0o700)
    os.chmod(bdir, 0o700)
    for p in (PEERS_PATH, CHAP_PATH, HOOK_PATH):
        if p.is_file():
            shutil.copy2(p, bdir / p.name)
            os.chmod(bdir / p.name, 0o600)
    return bdir


def save_config(body: dict) -> dict:
    if not EXTRA_LOCK.acquire(blocking=False):
        raise ValueError("Сохранение уже выполняется, подожди")
    try:
        old_peers = PEERS_PATH.read_text(encoding="utf-8", errors="replace") if PEERS_PATH.is_file() else ""
        old_chap = CHAP_PATH.read_text(encoding="utf-8", errors="replace") if CHAP_PATH.is_file() else ""
        old_cfg = parse_peers(old_peers)
        new_peers, peers_changed = build_peers_text(old_peers, body)
        new_chap, chap_changed = build_chap_text(old_chap, old_cfg["username"], body)
        force_restart = bool(body.get("force_restart", False))
        if not peers_changed and not chap_changed and not force_restart:
            return {
                "ok": True,
                "changed": False,
                "restarted": False,
                "message": "Изменений нет — файлы не тронуты, pppoe-rt не перезапускался.",
                "config": get_config(False),
            }
        backup = _backup_files()
        dip_gid = grp.getgrnam("dip").gr_gid
        try:
            if peers_changed or force_restart:
                _atomic_write(PEERS_PATH, new_peers, 0o640, 0, dip_gid)
            if chap_changed or force_restart:
                _atomic_write(CHAP_PATH, new_chap, 0o600, 0, 0)
            rc, _, err = run_cmd(["systemctl", "restart", PPP_SERVICE], timeout=20)
            if rc != 0:
                raise RuntimeError(f"systemctl restart {PPP_SERVICE} завершился с rc={rc}: {err}")
            if wait_ppp_up(30.0):
                return {
                    "ok": True,
                    "changed": bool(peers_changed or chap_changed),
                    "restarted": True,
                    "backup": str(backup),
                    "message": "PPPoE-настройки сохранены, pppoe-rt перезапущен, ppp0 поднялся.",
                    "config": get_config(False),
                }
            raise RuntimeError("ppp0 не поднялся за 30 секунд после перезапуска")
        except Exception as e:
            # rollback to backups and restart old config
            rb_msg = ""
            try:
                for name, dest, mode, uid, gid in (
                    ("rt", PEERS_PATH, 0o640, 0, dip_gid),
                    ("chap-secrets", CHAP_PATH, 0o600, 0, 0),
                ):
                    src = backup / name
                    if src.is_file():
                        _atomic_write(dest, src.read_text(encoding="utf-8", errors="replace"), mode, uid, gid)
                run_cmd(["systemctl", "restart", PPP_SERVICE], timeout=20)
                rb_ok = wait_ppp_up(25.0)
                rb_msg = " Старая конфигурация восстановлена из бэкапа" + (", ppp0 поднялся." if rb_ok else ", но ppp0 не поднялся!")
            except Exception as re_err:
                rb_msg = f" Ошибка отката: {re_err}"
            raise RuntimeError(f"{e}.{rb_msg} (бэкап: {backup})")
    finally:
        EXTRA_LOCK.release()


DNSMASQ_FLAGS = {
    "filter-AAAA": "filter_aaaa",
    "domain-needed": "domain_needed",
    "bogus-priv": "bogus_priv",
    "stop-dns-rebind": "stop_dns_rebind",
}


def _valid_dns_target(raw: str, allow_empty: bool = False) -> bool:
    s = (raw or "").strip()
    if not s:
        return allow_empty
    if len(s) > 128 or any(c.isspace() for c in s) or "/" in s:
        return False
    host, port = s, ""
    if "#" in s:
        host, port = s.rsplit("#", 1)
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253})", host))


def _valid_bootstrap(raw: str) -> bool:
    s = (raw or "").strip()
    if not s or len(s) > 128 or any(c.isspace() for c in s):
        return False
    host, port = s, "53"
    if ":" in s:
        parts = s.rsplit(":", 1)
        host, port = parts[0], parts[1]
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return port.isdigit() and 1 <= int(port) <= 65535


def parse_dnsmasq_text(text: str) -> dict:
    cfg = {
        "upstream": "",
        "upstreams": [],
        "filter_aaaa": False,
        "domain_needed": False,
        "bogus_priv": False,
        "stop_dns_rebind": False,
        "cache_size": 0,
        "edns_packet_max": 0,
        "domain_servers": [],
        "interfaces": [],
    }
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("server="):
            rest = s[len("server="):]
            if rest.startswith("/"):
                cfg["domain_servers"].append(s)
            else:
                if rest not in cfg["upstreams"]:
                    cfg["upstreams"].append(rest)
                if not cfg["upstream"]:
                    cfg["upstream"] = rest
        elif s in DNSMASQ_FLAGS:
            cfg[DNSMASQ_FLAGS[s]] = True
        elif s.startswith("cache-size="):
            cfg["cache_size"] = _parse_int(s.split("=", 1)[1], 0)
        elif s.startswith("edns-packet-max="):
            cfg["edns_packet_max"] = _parse_int(s.split("=", 1)[1], 0)
        elif s.startswith("interface="):
            cfg["interfaces"].append(s.split("=", 1)[1].strip())
    return cfg


def build_dnsmasq_text(old_text: str, cfg_in: dict) -> tuple[str, bool]:
    if isinstance(cfg_in.get("upstreams"), str):
        raw_ups = cfg_in["upstreams"].splitlines()
    elif isinstance(cfg_in.get("upstreams"), list):
        raw_ups = [str(x).strip() for x in cfg_in["upstreams"]]
    else:
        raw_ups = [str(cfg_in.get("upstream") or "").strip()]
    upstreams: list[str] = []
    for raw in raw_ups:
        s = str(raw or "").strip()
        if not s:
            continue
        if not _valid_dns_target(s):
            raise ValueError("dnsmasq upstream: укажи IP или домен с необязательным #портом (например 127.0.0.1#5053)")
        if s not in upstreams:
            upstreams.append(s)
    if not upstreams:
        raise ValueError("Нужен хотя бы один upstream-сервер DNS")
    flags_in = {
        k: bool(cfg_in.get(k, False))
        for k in ("filter_aaaa", "domain_needed", "bogus_priv", "stop_dns_rebind")
    }
    cache_size = int(cfg_in.get("cache_size") if cfg_in.get("cache_size") is not None else 10000)
    edns = int(cfg_in.get("edns_packet_max") if cfg_in.get("edns_packet_max") is not None else 1232)
    if not (0 <= cache_size <= 1_000_000):
        raise ValueError("dnsmasq cache-size: 0–1000000")
    if not (512 <= edns <= 4096):
        raise ValueError("dnsmasq edns-packet-max: 512–4096")
    raw_rules = cfg_in.get("domain_servers")
    if isinstance(raw_rules, str):
        rules_in = raw_rules.splitlines()
    elif isinstance(raw_rules, list):
        rules_in = [str(x) for x in raw_rules]
    else:
        rules_in = []
    domain_servers: list[str] = []
    seen_rules: set[str] = set()
    for raw in rules_in:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("server=/"):
            raise ValueError(f"Правило пересылки должно начинаться с server=/домен/upstream: {line[:60]!r}")
        m = re.match(r"^server=/([^/\s]*)/([^\s]*)$", line)
        if not m:
            raise ValueError(f"Некорректное правило пересылки: {line[:80]!r}")
        dom, target = m.group(1), m.group(2)
        if dom and not re.fullmatch(r"[A-Za-z0-9._-]+", dom):
            raise ValueError(f"Некорректный домен в правиле: {dom!r}")
        if not dom and not target:
            raise ValueError("Пустое правило server=//")
        if not _valid_dns_target(target, allow_empty=True):
            raise ValueError(f"Некорректный upstream в правиле server=/{dom}/: {target!r}")
        norm = f"server=/{dom}/{target}"
        if norm not in seen_rules:
            seen_rules.add(norm)
            domain_servers.append(norm)
    if len(domain_servers) > 500:
        raise ValueError("Слишком много правил пересылки (максимум 500)")
    old_rules = [
        s.strip() for s in old_text.splitlines()
        if s.strip().startswith("server=/")
    ]
    rules_unchanged = old_rules == domain_servers
    out: list[str] = []
    general_done = False
    domain_done = False
    flags_seen: set[str] = set()
    scalars_seen: set[str] = set()

    def emit_general() -> None:
        nonlocal general_done
        if not general_done:
            out.extend(f"server={u}" for u in upstreams)
            general_done = True

    def emit_domain() -> None:
        nonlocal domain_done
        emit_general()
        if not domain_done:
            out.extend(domain_servers)
            domain_done = True

    for raw in old_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            out.append(raw)
            continue
        if s.startswith("server=/"):
            if rules_unchanged:
                out.append(raw)
            else:
                emit_domain()
            continue
        if s.startswith("server="):
            emit_general()
            continue
        if s in DNSMASQ_FLAGS:
            key = DNSMASQ_FLAGS[s]
            if key in flags_seen:
                continue
            flags_seen.add(key)
            if flags_in.get(key):
                out.append(s)
            continue
        if s.startswith("cache-size="):
            if "cache_size" in scalars_seen:
                continue
            scalars_seen.add("cache_size")
            out.append(f"cache-size={cache_size}")
            continue
        if s.startswith("edns-packet-max="):
            if "edns_packet_max" in scalars_seen:
                continue
            scalars_seen.add("edns_packet_max")
            out.append(f"edns-packet-max={edns}")
            continue
        out.append(raw)
    emit_general()
    if not domain_done and domain_servers and not rules_unchanged:
        out.extend(domain_servers)
    if "cache_size" not in scalars_seen:
        out.append(f"cache-size={cache_size}")
    if "edns_packet_max" not in scalars_seen:
        out.append(f"edns-packet-max={edns}")
    for opt, key in DNSMASQ_FLAGS.items():
        if flags_in.get(key) and key not in flags_seen:
            out.append(opt)
    new_text = "\n".join(out).rstrip("\n") + "\n"
    if not re.search(r"(?m)^\s*no-resolv\s*$", new_text):
        raise ValueError("В hub19.conf нет no-resolv — отказываюсь править")
    return new_text, (new_text != old_text)


def _parse_toml_string_list(val: str) -> list[str]:
    return re.findall(r"['\"]([^'\"]*)['\"]", val)


def _toml_string_list(items: list[str]) -> str:
    return "[" + ", ".join("'" + x.replace("'", "") + "'" for x in items) + "]"


def parse_dnscrypt_text(text: str) -> dict:
    cfg = {
        "listen_addresses": [],
        "server_names": [],
        "bootstrap_resolvers": [],
        "doh_servers": False,
        "require_dnssec": False,
        "require_nolog": False,
        "require_nofilter": False,
        "available_servers": [],
        "static_stamps": {},
    }
    static: set[str] = set()
    cur_static: str | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m_static = re.match(r"^\[static\.(?:'([^']+)'|\"([^\"]+)\")\]\s*$", s)
        if m_static:
            cur_static = m_static.group(1) or m_static.group(2)
            static.add(cur_static)
            continue
        if s.startswith("["):
            cur_static = None
            continue
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.*)$", s)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if cur_static and k == "stamp":
            vals = _parse_toml_string_list(v)
            if vals:
                cfg["static_stamps"][cur_static] = vals[0]
            continue
        if k == "listen_addresses":
            cfg["listen_addresses"] = _parse_toml_string_list(v)
        elif k == "server_names":
            cfg["server_names"] = _parse_toml_string_list(v)
        elif k == "bootstrap_resolvers":
            cfg["bootstrap_resolvers"] = _parse_toml_string_list(v)
        elif k in ("doh_servers", "require_dnssec", "require_nolog", "require_nofilter"):
            cfg[k] = v.split("#", 1)[0].strip().lower() == "true"
    cfg["available_servers"] = sorted(static | set(cfg["server_names"]))
    return cfg


def make_doh_stamp(ip: str, hostname: str, path: str = "/dns-query") -> str:
    def lp(s: str) -> bytes:
        b = s.encode("ascii")
        if len(b) > 255:
            raise ValueError("слишком длинная строка в DNS-штампе")
        return bytes([len(b)]) + b

    data = bytes([0x02]) + struct.pack("<Q", 0) + lp(ip) + lp("") + lp(hostname) + lp(path)
    return "sdns://" + base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def update_static_blocks(text: str, desired: dict[str, str]) -> str:
    if not desired:
        return text
    lines = text.rstrip("\n").splitlines()
    out: list[str] = []
    handled: set[str] = set()
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        s = line.strip()
        m_static = re.match(r"^\[static\.(?:'([^']+)'|\"([^\"]+)\")\]\s*$", s)
        if m_static:
            name = m_static.group(1) or m_static.group(2)
            sec = [line]
            j = i + 1
            while j < n and not lines[j].strip().startswith("["):
                sec.append(lines[j])
                j += 1
            if name in desired:
                handled.add(name)
                stamp = desired[name]
                found = False
                new_sec: list[str] = []
                for sl in sec:
                    if re.match(r"^\s*stamp\s*=", sl):
                        if not found:
                            new_sec.append(f"stamp = '{stamp}'")
                            found = True
                    else:
                        new_sec.append(sl)
                if not found:
                    new_sec.append(f"stamp = '{stamp}'")
                out.extend(new_sec)
            else:
                out.extend(sec)
            i = j
            continue
        out.append(line)
        i += 1
    for name, stamp in desired.items():
        if name in handled:
            continue
        out.append("")
        out.append(f"[static.'{name}']")
        out.append(f"stamp = '{stamp}'")
    return "\n".join(out).rstrip("\n") + "\n"


def build_dnscrypt_text(old_text: str, cfg_in: dict) -> tuple[str, bool]:
    old_cfg = parse_dnscrypt_text(old_text)
    available = set(old_cfg.get("available_servers") or [])
    static_desired = cfg_in.get("static_stamps") if isinstance(cfg_in.get("static_stamps"), dict) else {}
    if static_desired:
        available |= set(static_desired.keys())
    raw_names = cfg_in.get("server_names")
    if isinstance(raw_names, str):
        names_in = re.split(r"[,\s]+", raw_names.strip())
    elif isinstance(raw_names, list):
        names_in = [str(x).strip() for x in raw_names]
    else:
        names_in = list(old_cfg.get("server_names") or [])
    names: list[str] = []
    for name in names_in:
        if not name:
            continue
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
            raise ValueError(f"Некорректное имя DoH-сервера: {name!r}")
        if available and name not in available:
            raise ValueError(
                f"DoH-сервер «{name}» не описан в static-блоках конфига (доступны: {', '.join(sorted(available))})"
            )
        if name not in names:
            names.append(name)
    if not names:
        raise ValueError("Выбери хотя бы один DoH-сервер (server_names)")
    if len(names) > 8:
        raise ValueError("Слишком много DoH-серверов (максимум 8)")
    raw_bs = cfg_in.get("bootstrap_resolvers")
    if isinstance(raw_bs, str):
        bs_in = re.split(r"[,\s]+", raw_bs.strip())
    elif isinstance(raw_bs, list):
        bs_in = [str(x).strip() for x in raw_bs]
    else:
        bs_in = list(old_cfg.get("bootstrap_resolvers") or [])
    bs: list[str] = []
    for item in bs_in:
        if not item:
            continue
        s = item.strip()
        if not _valid_bootstrap(s):
            raise ValueError(f"Некорректный bootstrap-резолвер: {s!r} (нужно IP:порт)")
        if s not in bs:
            bs.append(s)
    if not bs:
        raise ValueError("Укажи хотя бы один bootstrap-резолвер")
    if len(bs) > 8:
        raise ValueError("Слишком много bootstrap-резолверов (максимум 8)")
    bools = {
        k: bool(cfg_in.get(k, old_cfg.get(k, False)))
        for k in ("doh_servers", "require_dnssec", "require_nolog", "require_nofilter")
    }
    new_vals = {
        "server_names": _toml_string_list(names),
        "doh_servers": "true" if bools["doh_servers"] else "false",
        "bootstrap_resolvers": _toml_string_list(bs),
        "require_dnssec": "true" if bools["require_dnssec"] else "false",
        "require_nolog": "true" if bools["require_nolog"] else "false",
        "require_nofilter": "true" if bools["require_nofilter"] else "false",
    }
    out: list[str] = []
    seen: set[str] = set()
    static_idx: int | None = None
    for raw in old_text.splitlines():
        s = raw.strip()
        if s.startswith("[static.") and static_idx is None:
            static_idx = len(out)
        m = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.*)$", s)
        if m and m.group(1) in new_vals and not s.startswith("["):
            k = m.group(1)
            if k in seen:
                continue
            seen.add(k)
            out.append(f"{k} = {new_vals[k]}")
            continue
        out.append(raw)
    missing = [f"{k} = {v}" for k, v in new_vals.items() if k not in seen]
    if missing:
        if static_idx is not None:
            out[static_idx:static_idx] = missing + [""]
        else:
            out.extend(missing)
    new_text = "\n".join(out).rstrip("\n") + "\n"
    if static_desired:
        new_text = update_static_blocks(new_text, {str(k): str(v) for k, v in static_desired.items()})
    if not re.search(r"(?m)^\s*listen_addresses\s*=", new_text):
        raise ValueError("В dnscrypt-proxy.toml нет listen_addresses — отказываюсь править")
    return new_text, (new_text != old_text)


def dns_query_a(name: str = "example.com", timeout: float = 3.0) -> tuple[bool, str]:
    tid = int.from_bytes(os.urandom(2), "big")
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".")) + b"\x00"
    pkt = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(pkt, ("127.0.0.1", 53))
        data, _ = s.recvfrom(4096)
    except Exception as e:
        return False, str(e)
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    if len(data) < 12:
        return False, "короткий DNS-ответ"
    rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if rid != tid:
        return False, "несовпадение DNS ID"
    rcode = flags & 0xF
    if rcode != 0:
        return False, f"DNS rcode={rcode}"
    if an < 1:
        return False, "DNS без A-записей"
    return True, "ok"


def normalize_dns_servers(raw) -> list[str]:
    if isinstance(raw, str):
        items = re.split(r"[,\s]+", raw.strip())
    elif isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    else:
        raise ValueError("servers должен быть списком IPv4-адресов")
    out: list[str] = []
    for s in items:
        if not s:
            continue
        try:
            ip = ipaddress.IPv4Address(s)
        except ValueError:
            raise ValueError(f"Некорректный IPv4 DNS-сервер: {s!r} (пример: 8.8.8.8)")
        if str(ip) in ("0.0.0.0", "255.255.255.255"):
            raise ValueError(f"Недопустимый IPv4 DNS-сервер: {s!r}")
        if str(ip) not in out:
            out.append(str(ip))
    if not out:
        raise ValueError("Добавь хотя бы один IPv4 DNS-сервер")
    if len(out) > 8:
        raise ValueError("Слишком много DNS-серверов (максимум 8)")
    return out


def load_dns_servers(dnsmasq: dict, dnscrypt: dict) -> list[str]:
    if DNS_SERVERS_FILE.is_file():
        try:
            data = json.loads(DNS_SERVERS_FILE.read_text(encoding="utf-8", errors="replace"))
            raw = data.get("servers") if isinstance(data, dict) else data
            vals = normalize_dns_servers(raw)
            if vals:
                return vals
        except Exception:
            pass
    out: list[str] = []
    for name in dnscrypt.get("server_names") or []:
        info = DOH_PROVIDERS.get(name)
        if info:
            ip = info["canonical"]
            if ip not in out:
                out.append(ip)
            continue
        m = re.match(r"^(cloudflare|quad9|google)-(\d+)-(\d+)-(\d+)-(\d+)$", str(name))
        if m:
            ip = ".".join(m.groups()[1:])
            try:
                ipaddress.IPv4Address(ip)
                if ip not in out:
                    out.append(ip)
            except ValueError:
                pass
    for up in dnsmasq.get("upstreams") or []:
        if str(up) == "127.0.0.1#5053":
            continue
        ip = str(up).split("#", 1)[0]
        try:
            ipaddress.IPv4Address(ip)
            if ip not in out:
                out.append(ip)
        except ValueError:
            pass
    return out or ["1.1.1.1", "9.9.9.9"]


def build_doh_plan(servers: list[str]) -> tuple[list[str], dict[str, str], list[str], list[str]]:
    names: list[str] = []
    stamps: dict[str, str] = {}
    doh_ips: list[str] = []
    plain_ips: list[str] = []
    for ip in servers:
        mapped = IP_TO_DOH.get(ip)
        if not mapped:
            plain_ips.append(ip)
            continue
        pname, info = mapped
        sname = pname if ip == info["canonical"] else f"{pname}-{ip.replace('.', '-')}"
        stamps[sname] = make_doh_stamp(ip, info["hostname"], info["path"])
        if sname not in names:
            names.append(sname)
        doh_ips.append(ip)
    return names, stamps, doh_ips, plain_ips


def get_dns_config() -> dict:
    hub_text = DNSMASQ_HUB.read_text(encoding="utf-8", errors="replace") if DNSMASQ_HUB.is_file() else ""
    toml_text = DNSCRYPT_TOML.read_text(encoding="utf-8", errors="replace") if DNSCRYPT_TOML.is_file() else ""
    dnsmasq = parse_dnsmasq_text(hub_text)
    dnscrypt = parse_dnscrypt_text(toml_text)
    dhcp_dns: list[str] = []
    if DNSMASQ_DHCP.is_file():
        for line in DNSMASQ_DHCP.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("dhcp-option=") and "tag:dns_" not in s and "option:dns-server," in s:
                dhcp_dns.extend(x.strip() for x in s.split("option:dns-server,", 1)[1].split(",") if x.strip())
    resolv: list[str] = []
    if Path("/etc/resolv.conf").is_file():
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("nameserver "):
                resolv.append(s.split(None, 1)[1].strip())
    peers_text = PEERS_PATH.read_text(encoding="utf-8", errors="replace") if PEERS_PATH.is_file() else ""
    provider_dns_ignored = not any(
        tokenize_line(l.strip())[0] == "usepeerdns"
        for l in peers_text.splitlines()
        if l.strip() and not l.strip().startswith("#") and tokenize_line(l.strip())
    )
    dnsmasq_active = run_cmd(["systemctl", "is-active", "dnsmasq"])[1] or "inactive"
    dnscrypt_active = run_cmd(["systemctl", "is-active", "dnscrypt-proxy"])[1] or "inactive"
    listeners = ["127.0.0.1:53"]
    for ifn in (os.environ.get("MC_LAN_IFACE", "enp1s0").strip(), os.environ.get("MC_WG_IFACE", "wg0").strip()):
        if not ifn:
            continue
        rc_i, out_i, _ = run_cmd(["ip", "-4", "-o", "addr", "show", "dev", ifn])
        if rc_i == 0:
            for line in out_i.splitlines():
                parts = line.split()
                if "inet" in parts:
                    ip_only = parts[parts.index("inet") + 1].split("/", 1)[0]
                    ep = f"{ip_only}:53"
                    if ep not in listeners:
                        listeners.append(ep)
    if len(listeners) == 1 and os.environ.get("MC_GATEWAY_IP", "").strip():
        listeners.append(f"{os.environ['MC_GATEWAY_IP'].strip()}:53")
    extra_dns = os.environ.get("MC_EXTRA_DNS_INFO", "").strip()
    readonly = {
        "hub_path": str(DNSMASQ_HUB),
        "toml_path": str(DNSCRYPT_TOML),
        "dhcp_path": str(DNSMASQ_DHCP),
        "listeners": listeners,
        "extra_dns": extra_dns,
        "upstream_listen": ", ".join(dnscrypt.get("listen_addresses") or ["127.0.0.1:5053"]),
        "upstreams": dnsmasq.get("upstreams") or ([dnsmasq["upstream"]] if dnsmasq.get("upstream") else []),
        "dhcp_dns": sorted(set(dhcp_dns)),
        "resolv_conf": resolv,
        "provider_dns_ignored": provider_dns_ignored,
        "dnsmasq_active": dnsmasq_active,
        "dnscrypt_active": dnscrypt_active,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(DNSMASQ_HUB.stat().st_mtime)) if DNSMASQ_HUB.is_file() else "",
    }
    servers = load_dns_servers(dnsmasq, dnscrypt)
    return {"servers": servers, "dnsmasq": dnsmasq, "dnscrypt": dnscrypt, "readonly": readonly}


def _atomic_write_keep(path: Path, text: str) -> None:
    try:
        st = path.stat()
        mode, uid, gid = st.st_mode & 0o777, st.st_uid, st.st_gid
    except Exception:
        mode, uid, gid = 0o644, 0, 0
    _atomic_write(path, text, mode, uid, gid)


def save_dns_config(body: dict) -> dict:
    if not EXTRA_LOCK.acquire(blocking=False):
        raise ValueError("Сохранение уже выполняется, подожди")
    backup = None
    written = False
    try:
        old_hub = DNSMASQ_HUB.read_text(encoding="utf-8", errors="replace") if DNSMASQ_HUB.is_file() else ""
        old_toml = DNSCRYPT_TOML.read_text(encoding="utf-8", errors="replace") if DNSCRYPT_TOML.is_file() else ""
        old_dns = parse_dnsmasq_text(old_hub)
        old_dnscrypt = parse_dnscrypt_text(old_toml)
        dns_in = body.get("dnsmasq") if isinstance(body.get("dnsmasq"), dict) else {}
        dnscrypt_in = body.get("dnscrypt") if isinstance(body.get("dnscrypt"), dict) else {}
        servers_mode = "servers" in body
        servers_new: list[str] | None = None
        doh_ips: list[str] = []
        plain_ips: list[str] = []
        merged_dns = dict(old_dns)
        for k in ("upstream", "filter_aaaa", "domain_needed", "bogus_priv", "stop_dns_rebind",
                  "upstreams", "cache_size", "edns_packet_max", "domain_servers"):
            if k in dns_in:
                merged_dns[k] = dns_in[k]
        merged_dnscrypt = dict(old_dnscrypt)
        for k in ("server_names", "doh_servers", "bootstrap_resolvers",
                  "require_dnssec", "require_nolog", "require_nofilter", "static_stamps"):
            if k in dnscrypt_in:
                merged_dnscrypt[k] = dnscrypt_in[k]
        if servers_mode:
            servers_new = normalize_dns_servers(body.get("servers"))
            doh_names, doh_stamps, doh_ips, plain_ips = build_doh_plan(servers_new)
            upstreams = (["127.0.0.1#5053"] if doh_ips else []) + plain_ips
            merged_dns["upstreams"] = upstreams
            merged_dns["upstream"] = upstreams[0]
            if doh_names:
                merged_dnscrypt["server_names"] = doh_names
                merged_dnscrypt["static_stamps"] = doh_stamps
            else:
                # Только обычные DNS-серверы: dnscrypt-proxy не используется dnsmasq,
                # но его конфиг оставляем валидным.
                merged_dnscrypt["server_names"] = list(old_dnscrypt.get("server_names") or ["cloudflare", "quad9"])
                merged_dnscrypt["static_stamps"] = {}
        new_hub, hub_changed = build_dnsmasq_text(old_hub, merged_dns)
        new_toml, toml_changed = build_dnscrypt_text(old_toml, merged_dnscrypt)
        force = bool(body.get("force_restart", False))
        if not hub_changed and not toml_changed and not force:
            if servers_mode and servers_new is not None:
                old_list = load_dns_servers(old_dns, old_dnscrypt)
                if old_list != servers_new:
                    _atomic_write(
                        DNS_SERVERS_FILE,
                        json.dumps({"servers": servers_new}, ensure_ascii=False, indent=2) + "\n",
                        0o644, 0, 0,
                    )
                    return {
                        "ok": True,
                        "changed": True,
                        "restarted": False,
                        "message": "Список DNS-серверов сохранён (конфиги сервисов не изменились).",
                        "dns": get_dns_config(),
                    }
            return {
                "ok": True,
                "changed": False,
                "restarted": False,
                "message": "Изменений нет — файлы не тронуты, DNS-сервисы не перезапускались.",
                "dns": get_dns_config(),
            }
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = DNS_BACKUP_ROOT / stamp
        suffix = 1
        while backup.exists():
            backup = DNS_BACKUP_ROOT / f"{stamp}-{suffix}"
            suffix += 1
        backup.mkdir(parents=True, mode=0o700)
        os.chmod(DNS_BACKUP_ROOT, 0o700)
        os.chmod(backup, 0o700)
        for p in (DNSMASQ_HUB, DNSCRYPT_TOML, DNSMASQ_DHCP):
            if p.is_file():
                shutil.copy2(p, backup / p.name)
                os.chmod(backup / p.name, 0o600)
        _atomic_write_keep(DNSMASQ_HUB, new_hub)
        _atomic_write_keep(DNSCRYPT_TOML, new_toml)
        written = True
        rc, out, err = run_cmd(
            ["dnsmasq", "--test", "-7", "/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new"],
            timeout=10,
        )
        combined = (out + "\n" + err).strip()
        if rc != 0 or "syntax check OK" not in combined:
            raise RuntimeError(f"dnsmasq --test не прошёл: {combined[-500:]}")
        rc, out, err = run_cmd(
            ["/usr/sbin/dnscrypt-proxy", "-check", "-config", str(DNSCRYPT_TOML)],
            timeout=20,
        )
        if rc != 0:
            raise RuntimeError(f"dnscrypt-proxy -check не прошёл: {(err or out)[-500:]}")
        rc1, _, e1 = run_cmd(["systemctl", "restart", "dnscrypt-proxy"], timeout=20)
        rc2, _, e2 = run_cmd(["systemctl", "restart", "dnsmasq"], timeout=20)
        if rc1 != 0 or rc2 != 0:
            raise RuntimeError(f"Не удалось перезапустить DNS-сервисы: dnscrypt rc={rc1} {e1}; dnsmasq rc={rc2} {e2}")
        ok_dns = False
        last_err = ""
        for _ in range(24):
            a = run_cmd(["systemctl", "is-active", "dnscrypt-proxy"])[1]
            b = run_cmd(["systemctl", "is-active", "dnsmasq"])[1]
            if a == "active" and b == "active":
                okq, msg = dns_query_a("example.com", 1.0)
                if okq:
                    ok_dns = True
                    break
                last_err = msg
            time.sleep(0.5)
        if not ok_dns:
            raise RuntimeError("DNS не отвечает после перезапуска" + (f": {last_err}" if last_err else ""))
        if servers_mode and servers_new is not None:
            _atomic_write(
                DNS_SERVERS_FILE,
                json.dumps({"servers": servers_new}, ensure_ascii=False, indent=2) + "\n",
                0o644, 0, 0,
            )
        elif not servers_mode and DNS_SERVERS_FILE.is_file():
            try:
                DNS_SERVERS_FILE.unlink()
            except Exception:
                pass
        cfg = get_dns_config()
        extra = ""
        if servers_mode:
            extra = f" (DoH: {len(doh_ips)}, обычных DNS: {len(plain_ips)})"
        return {
            "ok": True,
            "changed": bool(hub_changed or toml_changed or servers_mode),
            "restarted": True,
            "backup": str(backup),
            "message": f"DNS-настройки сохранены{extra}, dnscrypt-proxy и dnsmasq перезапущены, проверка resolve OK.",
            "dns": cfg,
        }
    except Exception as e:
        rb_msg = ""
        if backup is not None and written:
            try:
                for name, dest in (
                    ("hub19.conf", DNSMASQ_HUB),
                    ("dnscrypt-proxy.toml", DNSCRYPT_TOML),
                ):
                    src = backup / name
                    if src.is_file():
                        _atomic_write_keep(dest, src.read_text(encoding="utf-8", errors="replace"))
                run_cmd(["systemctl", "restart", "dnscrypt-proxy"], timeout=20)
                run_cmd(["systemctl", "restart", "dnsmasq"], timeout=20)
                rb_ok = False
                for _ in range(16):
                    okq, _ = dns_query_a("example.com", 1.0)
                    if okq:
                        rb_ok = True
                        break
                    time.sleep(0.5)
                rb_msg = " Старые файлы восстановлены из бэкапа" + (", DNS отвечает." if rb_ok else ", но DNS НЕ отвечает!")
            except Exception as re_err:
                rb_msg = f" Ошибка отката: {re_err}"
        raise RuntimeError(f"{e}.{rb_msg}" + (f" (бэкап: {backup})" if backup else ""))
    finally:
        EXTRA_LOCK.release()


def handle(req: dict) -> dict:
    action = str(req.get("action") or "")
    if action.startswith("of_"):
        res = openflux_helper.handle_openflux(action, req, EXTRA_LOCK)
        if res is not None:
            return res
    if action == "get_config":
        include_pw = bool(req.get("include_password", False))
        return {"ok": True, "config": get_config(include_pw)}
    if action == "save":
        cfg = req.get("config")
        if not isinstance(cfg, dict):
            raise ValueError("config должен быть объектом")
        return save_config(cfg)
    if action == "get_dns_config":
        return {"ok": True, "dns": get_dns_config()}
    if action == "save_dns_config":
        cfg = req.get("config")
        if not isinstance(cfg, dict):
            raise ValueError("config должен быть объектом")
        return save_dns_config(cfg)
    if action == "get_wan_alt_status":
        r = subprocess.run([WAN_ALT_CTL, "status"], text=True, capture_output=True, timeout=6)
        if r.returncode != 0:
            raise ValueError((r.stderr or r.stdout or "wan-alt-ctl status failed").strip())
        return json.loads(r.stdout)
    if action == "set_wan_port_mode":
        mode = str(req.get("mode") or "").strip().lower()
        if mode not in ("pppoe", "dhcp_field"):
            raise ValueError("Допустимые режимы: pppoe или dhcp_field")
        cmd = [WAN_ALT_CTL, "port-dhcp" if mode == "dhcp_field" else "port-pppoe"]
        with EXTRA_LOCK:
            r = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        if r.returncode != 0:
            raise ValueError((r.stderr or r.stdout or "wan-alt-ctl failed").strip())
        return json.loads(r.stdout)
    if action == "set_wan_alt_route_mode":
        rm = str(req.get("route_mode") or "").strip().lower()
        if rm not in ("auto", "primary", "off"):
            raise ValueError("Допустимые режимы: auto, primary, off")
        with EXTRA_LOCK:
            r = subprocess.run([WAN_ALT_CTL, "route-mode", rm], text=True, capture_output=True, timeout=10)
        if r.returncode != 0:
            raise ValueError((r.stderr or r.stdout or "wan-alt-ctl route-mode failed").strip())
        return json.loads(r.stdout)
    raise ValueError(f"Неизвестное действие: {action!r}")


def serve() -> None:
    SOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        SOCK_PATH.unlink()
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCK_PATH))
    try:
        mihomo_gid = grp.getgrnam("mihomo").gr_gid
    except KeyError:
        mihomo_gid = os.getgid()
    os.chown(SOCK_PATH, 0, mihomo_gid)
    os.chmod(SOCK_PATH, 0o660)
    srv.listen(16)
    while True:
        try:
            conn, _ = srv.accept()
        except KeyboardInterrupt:
            break
        except Exception:
            time.sleep(0.5)
            continue
        threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()


def _handle_conn(conn: socket.socket) -> None:
    try:
        conn.settimeout(130)
        data = b""
        while b"\n" not in data and len(data) < 1_000_000:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            return
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("Запрос должен быть JSON-объектом")
            resp = handle(req)
        except Exception as e:
            resp = {"ok": False, "error": str(e)}
        conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
    except Exception:
        traceback.print_exc()
    finally:
        try:
            conn.close()
        except Exception:
            pass


if __name__ == "__main__":
    serve()
