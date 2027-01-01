#!/usr/bin/env python3
"""Safely renders /etc/dnsmasq.d/lan-dhcp.conf from /etc/mihomo/panel/dhcp-reservations.json."""
import datetime
import ipaddress
import json
import os
import pwd
import grp
import re
import subprocess
import sys
from pathlib import Path

SRC = Path("/etc/mihomo/panel/dhcp-reservations.json")
NAMES_FILE = Path("/etc/mihomo/panel/device-names.json")
DST = Path("/etc/dnsmasq.d/lan-dhcp.conf")
STATUS = Path("/etc/mihomo/panel/dhcp-sync-status.json")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
LAN_IFACE = os.environ.get("MC_LAN_IFACE", "enp1s0").strip()
LAN_NET = ipaddress.IPv4Network(os.environ.get("MC_LAN_SUBNET", "192.168.1.0/24").strip())
DHCP_RANGE = os.environ.get("MC_DHCP_RANGE", "192.168.1.33,192.168.1.152,255.255.255.0,7h").strip()
PROTECTED_MAC = os.environ.get("MC_PROTECTED_MAC", "").strip().lower()
PROTECTED_IP = os.environ.get("MC_GATEWAY_IP", "192.168.1.1").strip()


def write_status(ok: bool, count: int, error: str = "") -> None:
    payload = {
        "ok": ok,
        "ts": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="seconds"),
        "count": count,
        "error": error[:400],
    }
    tmp = STATUS.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    try:
        uid = pwd.getpwnam("mihomo").pw_uid
        gid = grp.getgrnam("mihomo").gr_gid
        os.chown(tmp, uid, gid)
    except Exception:
        pass
    os.replace(tmp, STATUS)


def sanitize_comment(s: str) -> str:
    return re.sub(r"[\r\n]+", " ", str(s or "")).strip()[:64]


def parse_custom_dns(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    ips = []
    for part in re.split(r"[\s,;]+", text):
        if not part:
            continue
        ip = ipaddress.IPv4Address(part)
        if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            raise ValueError(f"forbidden DNS IP: {part}")
        s = str(ip)
        if s not in ips:
            ips.append(s)
    if len(ips) > 3:
        raise ValueError("too many DNS servers (max 3)")
    return ",".join(ips)


def main() -> int:
    try:
        data = json.loads(SRC.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("dhcp-reservations.json must be a JSON array")
    except Exception as e:
        write_status(False, 0, f"read error: {e}")
        return 1

    names = {}
    if NAMES_FILE.is_file():
        try:
            raw_n = json.loads(NAMES_FILE.read_text(encoding="utf-8"))
            if isinstance(raw_n, dict):
                names = {str(k).lower(): sanitize_comment(v) for k, v in raw_n.items()}
        except Exception:
            pass

    seen_macs = set()
    seen_ips = set()
    clean = []
    for row in data:
        if not isinstance(row, dict):
            raise ValueError("entry must be an object")
        mac = str(row.get("mac") or "").strip().lower()
        ip_s = str(row.get("ip") or "").strip()
        if not MAC_RE.match(mac) or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            write_status(False, len(clean), f"invalid MAC: {mac}")
            return 1
        try:
            ip = ipaddress.IPv4Address(ip_s)
        except ValueError:
            write_status(False, len(clean), f"invalid IP: {ip_s}")
            return 1
        lan_hosts = list(LAN_NET.hosts())
        router_guess = lan_hosts[0] if lan_hosts else None
        if ip not in LAN_NET or ip in (LAN_NET.network_address, LAN_NET.broadcast_address) or (router_guess and ip == router_guess and str(ip) != PROTECTED_IP):
            write_status(False, len(clean), f"IP out of allowed range {LAN_NET}: {ip_s}")
            return 1
        if mac in seen_macs:
            write_status(False, len(clean), f"duplicate MAC: {mac}")
            return 1
        if ip_s in seen_ips:
            write_status(False, len(clean), f"duplicate IP: {ip_s}")
            return 1
        seen_macs.add(mac)
        seen_ips.add(ip_s)
        try:
            dns_s = parse_custom_dns(row.get("dns") or "")
        except ValueError as e:
            write_status(False, len(clean), f"invalid DNS for {mac}: {e}")
            return 1
        nm = sanitize_comment(row.get("name") or names.get(mac, ""))
        clean.append((mac, ip_s, nm, dns_s))

    if PROTECTED_MAC and PROTECTED_IP not in seen_ips:
        clean.append((PROTECTED_MAC, PROTECTED_IP, "gateway", ""))

    clean.sort(key=lambda x: tuple(int(o) for o in x[1].split(".")))
    has_custom_dns = any(x[3] for x in clean)
    default_dns_line = (
        f"dhcp-option=interface:{LAN_IFACE},tag:!custom_dns,option:dns-server,{PROTECTED_IP}"
        if has_custom_dns
        else f"dhcp-option=interface:{LAN_IFACE},option:dns-server,{PROTECTED_IP}"
    )

    lines = [
        f"# DHCP для основной LAN {LAN_NET} (генерируется sync-lan-dhcp.py из mihomo-panel :9091)",
        "# Убедитесь, что другой DHCP-сервер на этом интерфейсе отключён!",
        f"dhcp-range=interface:{LAN_IFACE},{DHCP_RANGE}",
        f"dhcp-option=interface:{LAN_IFACE},option:router,{PROTECTED_IP}",
        default_dns_line,
        "# Статические привязки MAC -> IP:",
    ]
    for mac, ip_s, nm, dns_s in clean:
        comment = f"  # {nm}" if nm else ""
        if dns_s:
            tag = "dns_" + mac.replace(":", "")
            lines.append(f"dhcp-host={mac},set:custom_dns,set:{tag},{ip_s}{comment}")
            lines.append(f"dhcp-option=tag:{tag},option:dns-server,{dns_s}")
        else:
            lines.append(f"dhcp-host={mac},{ip_s}{comment}")

    new_content = "\n".join(lines) + "\n"
    prev_content = DST.read_text(encoding="utf-8") if DST.is_file() else ""
    if new_content == prev_content:
        write_status(True, len(clean), "")
        return 0

    tmp = DST.with_suffix(".conf.tmp")
    tmp.write_text(new_content, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, DST)

    test = subprocess.run(["dnsmasq", "--test"], capture_output=True, text=True, timeout=10)
    if test.returncode != 0:
        DST.write_text(prev_content, encoding="utf-8")
        os.chmod(DST, 0o644)
        err = (test.stderr or test.stdout or "dnsmasq --test failed").strip()
        write_status(False, len(clean), err)
        return 1

    r = subprocess.run(["systemctl", "restart", "dnsmasq"], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "systemctl restart dnsmasq failed").strip()
        write_status(False, len(clean), err)
        return 1

    write_status(True, len(clean), "")
    return 0


if __name__ == "__main__":
    sys.exit(main())
