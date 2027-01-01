"""OpenFlux VPS & local client orchestration helper for mihomo-panel (runs as root via wan_helper)."""
from __future__ import annotations

import base64
import grp
import http.client
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

OF_BIN = Path("/usr/local/bin/openflux")
OF_NODES_DIR = Path("/etc/openflux/nodes")
OF_STATE_DIR = Path("/var/lib/openflux")
OF_COOKIES_DIR = Path("/etc/openflux/cookies")
OF_SSH_KEY = Path(os.environ.get("MC_OPENFLUX_SSH_KEY", "/etc/openflux/ssh/id_openflux"))
OF_SSH_PUB = Path(str(OF_SSH_KEY) + ".pub")
OF_SERVERS_FILE = Path("/etc/mihomo/panel/openflux_servers.json")
NFT_CONF = Path("/etc/nftables.conf")
OF_INSTALLER_URL = "https://raw.githubusercontent.com/p1neappleXpress/OpenFlux/main/deploy/node-install.sh"
_COOKIE_SERVICES = ("yandex", "mailru", "avito")
_YDISK_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:153.0) Gecko/20100101 Firefox/153.0"
_TELEMOST_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36"

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,126}$")
_USER_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_CHAN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")


def _run(cmd: list[str], timeout: int = 15, stdin_data: str | None = None) -> tuple[int, str, str]:
    r = subprocess.run(cmd, input=stdin_data, text=True, capture_output=True, timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def clean_node_name(raw: str) -> str:
    nm = re.sub(r"[^A-Za-z0-9._-]+", "-", (raw or "").strip()).strip("._-")
    if not nm or not _NODE_NAME_RE.match(nm):
        raise ValueError("Имя ноды: латиница, цифры, . _ - (1–48 символов)")
    return nm


def validate_ssh_target(host: str, port: int, user: str) -> tuple[str, int, str]:
    h = (host or "").strip()
    if not _HOST_RE.match(h):
        raise ValueError(f"Некорректный адрес сервера: {host!r}")
    p = int(port or 22)
    if not (1 <= p <= 65535):
        raise ValueError(f"Некорректный SSH-порт: {port!r}")
    u = (user or "root").strip()
    if not _USER_RE.match(u):
        raise ValueError(f"Некорректный SSH-пользователь: {user!r}")
    return h, p, u


def load_servers() -> list[dict]:
    if not OF_SERVERS_FILE.is_file():
        return []
    try:
        data = json.loads(OF_SERVERS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_servers(servers: list[dict]) -> None:
    OF_SERVERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = OF_SERVERS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(servers, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    mihomo_gid = grp.getgrnam("mihomo").gr_gid
    os.chown(tmp, 0, mihomo_gid)
    os.chmod(tmp, 0o640)
    os.replace(tmp, OF_SERVERS_FILE)


def parse_local_node(ndir: Path) -> dict:
    name = ndir.name
    conf_p = ndir / "client.conf"
    key_p = ndir / "encryption-key"
    env_p = ndir / "env"
    if not conf_p.is_file():
        return {}
    txt_c = conf_p.read_text(encoding="utf-8", errors="replace")
    socks_port = 0
    ctx_url = ""
    direct_dial = ""
    transports: list[dict] = []
    cur_sec = ""
    cur_kv: dict[str, str] = {}

    def flush_sec() -> None:
        nonlocal direct_dial
        if cur_sec.startswith("Transport "):
            ttype = cur_kv.get("Type") or cur_sec.split(" ", 1)[1]
            if ttype == "direct":
                direct_dial = cur_kv.get("Dial") or ""
            elif cur_kv.get("URL"):
                transports.append({"type": ttype, "url": cur_kv["URL"]})

    for raw in txt_c.splitlines():
        st = raw.strip()
        if not st or st.startswith("#"):
            continue
        if st.startswith("[") and st.endswith("]"):
            flush_sec()
            cur_sec = st[1:-1].strip()
            cur_kv = {}
            continue
        if "=" in st:
            k, v = [x.strip() for x in st.split("=", 1)]
            if not cur_sec:
                if k == "Socks5" and ":" in v:
                    try:
                        socks_port = int(v.rsplit(":", 1)[1])
                    except ValueError:
                        pass
                elif k == "URL":
                    ctx_url = v
            else:
                cur_kv[k] = v
    flush_sec()

    negotiate = False
    if env_p.is_file():
        negotiate = "--negotiate" in env_p.read_text(encoding="utf-8", errors="replace")

    state = _run(["systemctl", "is-active", f"openflux-client@{name}"])[1] or "inactive"
    remote_ip = direct_dial.rsplit(":", 1)[0] if ":" in direct_dial else ""
    link = ""
    if key_p.is_file() and (direct_dial or transports):
        secret = key_p.read_text(encoding="utf-8", errors="replace").strip()
        if secret:
            tlist = ([{"type": "direct", "dial": direct_dial}] if direct_dial else []) + transports
            payload: dict = {"name": name, "negotiate": negotiate, "codec": "batched", "secret": secret, "transports": tlist}
            if ctx_url:
                payload["context"] = ctx_url
            rc, out, _ = _run([str(OF_BIN), "--make-link", "-"], timeout=5, stdin_data=json.dumps(payload))
            if rc == 0 and out:
                try:
                    link = json.loads(out).get("link") or ""
                except Exception:
                    pass

    return {
        "name": name,
        "port": socks_port,
        "remote_ip": remote_ip,
        "direct_dial": direct_dial,
        "transports": transports,
        "negotiate": negotiate,
        "active": state == "active",
        "state": state,
        "link": link,
    }


def nft_sync(extra_ssh: tuple[str, int] | None = None, extra_direct: tuple[str, int] | None = None) -> None:
    ssh_pairs: set[tuple[str, int]] = set()
    for s in load_servers():
        h = str(s.get("host") or "").strip()
        try:
            ipaddress.IPv4Address(h)
            ssh_pairs.add((h, int(s.get("port") or 22)))
        except Exception:
            pass
    if extra_ssh:
        try:
            ipaddress.IPv4Address(extra_ssh[0])
            ssh_pairs.add((extra_ssh[0], int(extra_ssh[1])))
        except Exception:
            pass

    direct_pairs: set[tuple[str, int]] = set()
    if OF_NODES_DIR.is_dir():
        for d in sorted(OF_NODES_DIR.iterdir()):
            if d.is_dir():
                info = parse_local_node(d)
                dial = info.get("direct_dial") or ""
                if ":" in dial:
                    hip, hp = dial.rsplit(":", 1)
                    try:
                        ipaddress.IPv4Address(hip)
                        direct_pairs.add((hip, int(hp)))
                    except Exception:
                        pass
    if extra_direct:
        try:
            ipaddress.IPv4Address(extra_direct[0])
            direct_pairs.add((extra_direct[0], int(extra_direct[1])))
        except Exception:
            pass

    for set_name, pairs in (("openflux_ssh", sorted(ssh_pairs)), ("openflux_direct", sorted(direct_pairs))):
        _run(["nft", "flush", "set", "inet", "filter", set_name], timeout=5)
        if pairs:
            elems = "{ " + ", ".join(f"{ip} . {pt}" for ip, pt in pairs) + " }"
            rc, _, err = _run(["nft", "add", "element", "inet", "filter", set_name, elems], timeout=5)
            if rc != 0:
                raise RuntimeError(f"nft add element {set_name} failed: {err}")

    if NFT_CONF.is_file():
        nft_txt = NFT_CONF.read_text(encoding="utf-8")

        def replace_set_elems(src: str, sname: str, pairs: list[tuple[str, int]]) -> str:
            pat = re.compile(rf"(set {sname}\s*\{{\s*type ipv4_addr \. inet_service\s*\n)(\s*elements = \{{[^}}]*\}}\s*\n)?", re.M)
            if not pairs:
                return pat.sub(r"\1", src, count=1)
            elems = ", ".join(f"{ip} . {pt}" for ip, pt in pairs)
            return pat.sub(rf"\1        elements = {{ {elems} }}\n", src, count=1)

        new_nft = replace_set_elems(nft_txt, "openflux_ssh", sorted(ssh_pairs))
        new_nft = replace_set_elems(new_nft, "openflux_direct", sorted(direct_pairs))
        if new_nft != nft_txt:
            tmp_nft = Path("/run/nftables.conf.of.tmp")
            try:
                tmp_nft.write_text(new_nft, encoding="utf-8")
                rc_t, _, err_t = _run(["nft", "-c", "-f", str(tmp_nft)], timeout=5)
                if rc_t != 0:
                    raise RuntimeError(f"nft -c -f failed: {err_t}")
                NFT_CONF.write_text(new_nft, encoding="utf-8")
                os.chmod(NFT_CONF, 0o644)
            finally:
                tmp_nft.unlink(missing_ok=True)


def ssh_run(host: str, port: int, user: str, remote_cmd: str, stdin_data: str | None = None, password: str | None = None, timeout: int = 45) -> str:
    h, p, u = validate_ssh_target(host, port, user)
    nft_sync(extra_ssh=(h, p))
    if not OF_SSH_KEY.is_file() or not OF_SSH_PUB.is_file():
        raise RuntimeError("На шлюзе не найден SSH-ключ (MC_OPENFLUX_SSH_KEY)")

    if password:
        pubkey = OF_SSH_PUB.read_text(encoding="utf-8").strip()
        td = tempfile.mkdtemp(prefix="of_ask_")
        try:
            ask_p = Path(td) / "ask.py"
            pw_p = Path(td) / "pw"
            pw_p.write_text(password, encoding="utf-8")
            os.chmod(pw_p, 0o600)
            ask_p.write_text(f"#!/usr/bin/env python3\nimport sys; sys.stdout.write(open({str(pw_p)!r}).read())\n", encoding="utf-8")
            os.chmod(ask_p, 0o700)
            env = dict(os.environ, SSH_ASKPASS=str(ask_p), SSH_ASKPASS_REQUIRE="force", DISPLAY="1")
            boot_cmd = (
                "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
                f"grep -qxF {json.dumps(pubkey)} ~/.ssh/authorized_keys || printf '%s\\n' {json.dumps(pubkey)} >> ~/.ssh/authorized_keys"
            )
            r = subprocess.run(
                ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/etc/openflux/ssh/known_hosts", "-o", "ConnectTimeout=10", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive", "-p", str(p), f"{u}@{h}", boot_cmd],
                env=env, text=True, capture_output=True, timeout=25,
            )
            if r.returncode != 0:
                raise RuntimeError(f"SSH bootstrap не удался: {(r.stderr or r.stdout).strip()[:240]}")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    ssh_cmd = [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=/etc/openflux/ssh/known_hosts",
        "-o", "ConnectTimeout=10", "-i", str(OF_SSH_KEY), "-p", str(p),
        f"{u}@{h}", remote_cmd,
    ]
    r2 = subprocess.run(ssh_cmd, input=stdin_data, text=True, capture_output=True, timeout=timeout)
    if r2.returncode != 0 and "Connection refused" in (r2.stderr or ""):
        time.sleep(2.5)
        r2 = subprocess.run(ssh_cmd, input=stdin_data, text=True, capture_output=True, timeout=timeout)
    if r2.returncode != 0:
        msg = (r2.stderr or r2.stdout or f"rc={r2.returncode}").strip()
        raise RuntimeError(f"SSH {u}@{h}:{p}: {msg[:300]}")
    return r2.stdout


def _parse_last_json(out: str) -> dict:
    for line in reversed((out or "").splitlines()):
        st = line.strip()
        if st.startswith("{") and st.endswith("}"):
            try:
                return json.loads(st)
            except Exception:
                pass
    raise RuntimeError(f"Ожидался JSON от node-install.sh, получено: {(out or '')[-300:]}")


def _remote_installer_prefix() -> str:
    return (
        'NI=/opt/openflux-node/node-install.sh; '
        'if [ ! -f "$NI" ]; then NI=/tmp/of-node-install.sh; '
        f'curl -fsSL "{OF_INSTALLER_URL}" -o "$NI" && chmod +x "$NI"; fi; '
    )


def make_link(name: str, host: str, port: int, key: str, context: str, transports: list[dict], negotiate: bool = True) -> str:
    tlist = [{"type": "direct", "dial": f"{host}:{int(port)}"}] + list(transports or [])
    payload: dict = {
        "name": name,
        "negotiate": negotiate,
        "codec": "batched",
        "secret": key,
        "transports": tlist,
    }
    if context:
        payload["context"] = context
    rc, out, err = _run([str(OF_BIN), "--make-link", "-"], timeout=6, stdin_data=json.dumps(payload))
    if rc != 0:
        raise RuntimeError(f"openflux --make-link ошибка: {err or out}")
    data = json.loads(out)
    if not data.get("link"):
        raise RuntimeError(str(data))
    return str(data["link"])


def parse_link(link: str) -> dict:
    raw = (link or "").strip()
    if not raw.startswith("openflux://"):
        raise ValueError("Ссылка должна начинаться с openflux://")
    rc, out, err = _run([str(OF_BIN), "--parse-link", "-"], timeout=6, stdin_data=raw)
    if rc != 0:
        raise ValueError(f"Некорректная ссылка OpenFlux: {err or out}")
    data = json.loads(out)
    if data.get("error"):
        raise ValueError(f"Ошибка ссылки OpenFlux: {data.get('error')}")
    cfg = data.get("config") or {}
    if not cfg.get("secret"):
        raise ValueError("В ссылке отсутствует secret-ключ")
    return data


def _pick_free_port(existing_name: str = "") -> int:
    if existing_name:
        cur = parse_local_node(OF_NODES_DIR / existing_name)
        if cur.get("port"):
            return int(cur["port"])
    used: set[int] = set()
    if OF_NODES_DIR.is_dir():
        for d in OF_NODES_DIR.iterdir():
            if d.is_dir():
                p = parse_local_node(d).get("port")
                if p:
                    used.add(int(p))
    out = _run(["ss", "-ltnH"])[1]
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and ":" in cols[3]:
            try:
                used.add(int(cols[3].rsplit(":", 1)[1]))
            except ValueError:
                pass
    for cand in range(1080, 1200):
        if cand not in used:
            return cand
    raise RuntimeError("Нет свободного локального порта 1080..1199")


def local_install_parsed(name: str, parsed: dict, enable: bool = True) -> dict:
    clean = clean_node_name(name)
    cfg = parsed["config"]
    secret = str(cfg["secret"]).strip()
    ctx = str(cfg.get("context") or parsed.get("context") or "").strip()
    negotiate = bool(cfg.get("negotiate", True))
    transports = list(cfg.get("transports") or [])
    if not transports:
        raise ValueError("В конфигурации OpenFlux нет транспортов")

    lport = _pick_free_port(clean)
    ndir = OF_NODES_DIR / clean
    sdir = OF_STATE_DIR / clean
    OF_NODES_DIR.mkdir(parents=True, exist_ok=True)
    ndir.mkdir(parents=True, exist_ok=True)
    sdir.mkdir(parents=True, exist_ok=True)
    of_gid = grp.getgrnam("openflux").gr_gid
    of_uid = int(_run(["id", "-u", "openflux"])[1])
    os.chown(sdir, of_uid, of_gid)
    os.chmod(sdir, 0o750)

    key_p = ndir / "encryption-key"
    conf_p = ndir / "client.conf"
    env_p = ndir / "env"
    key_p.write_text(secret + "\n", encoding="utf-8")

    lines = [
        f"# OpenFlux client {clean} (managed by mihomo-panel)",
        "Role = client",
        "Inbound = socks5",
        f"Socks5 = 127.0.0.1:{lport}",
        f"EncryptionKeyFile = {key_p}",
        f"CookieStore = {sdir}/cookies.json",
    ]
    if ctx:
        lines.append(f"URL = {ctx}")
    lines.append("")

    direct_dial = ""
    extra_direct = None
    carrier_names: list[str] = []
    seen_sec: dict[str, int] = {}
    for idx, tr in enumerate(transports):
        ttype = str(tr.get("type") or "").strip()
        if not ttype:
            continue
        cnt = seen_sec.get(ttype, 0) + 1
        seen_sec[ttype] = cnt
        sec_name = ttype if cnt == 1 else f"{ttype}-{cnt}"
        if ttype == "direct":
            dial = str(tr.get("dial") or "").strip()
            if not dial or ":" not in dial:
                raise ValueError(f"Некорректный direct dial: {dial!r}")
            direct_dial = dial
            hip, hp = dial.rsplit(":", 1)
            extra_direct = (hip, int(hp))
            lines.extend([
                f"[Transport {sec_name}]",
                "Type = direct",
                "Priority = 110",
                f"Dial = {dial}",
                "",
            ])
        else:
            url_v = str(tr.get("url") or "").strip()
            if not url_v:
                continue
            carrier_names.append(ttype)
            prio = max(40, 95 - idx * 5)
            lines.extend([
                f"[Transport {sec_name}]",
                f"Type = {ttype}",
                f"Priority = {prio}",
                f"URL = {url_v}",
                "",
            ])

    conf_p.write_text("\n".join(lines), encoding="utf-8")
    env_p.write_text("EXTRA_ARGS=--negotiate\n" if negotiate else "EXTRA_ARGS=\n", encoding="utf-8")
    for p_item in (OF_NODES_DIR, ndir):
        os.chown(p_item, 0, of_gid)
        os.chmod(p_item, 0o750)
    for p_item in (key_p, conf_p, env_p):
        os.chown(p_item, 0, of_gid)
        os.chmod(p_item, 0o640)

    nft_sync(extra_direct=extra_direct)
    unit = f"openflux-client@{clean}"
    if enable:
        rc, _, err = _run(["systemctl", "enable", unit], timeout=10)
        rc2, _, err2 = _run(["systemctl", "restart", unit], timeout=15)
        if rc != 0 or rc2 != 0:
            raise RuntimeError(f"Не удалось запустить {unit}: {err2 or err}")
        time.sleep(1.0)
    else:
        _run(["systemctl", "stop", unit], timeout=10)

    info = parse_local_node(ndir)
    parts = ([f"direct :{direct_dial.rsplit(':', 1)[1]}"] if direct_dial else [])
    for cname in carrier_names:
        if cname == "cupsonline":
            cnt = _unpack_rooms_count(next((t["url"] for t in info.get("transports") or [] if t.get("type") == "cupsonline"), ""))
            parts.append(f"cups.online ({cnt})" if cnt else "cups.online")
        elif cname == "avito":
            cnt = _unpack_rooms_count(next((t["url"] for t in info.get("transports") or [] if t.get("type") == "avito"), ""))
            parts.append(f"Avito ({cnt})" if cnt else "Avito")
        else:
            parts.append(cname)
    info["note"] = "OpenFlux (" + (" + ".join(parts) if parts else "custom") + ")"
    return info


def vps_scan_server(srv: dict) -> dict:
    h, p, u = validate_ssh_target(srv["host"], srv["port"], srv["user"])
    pref = _remote_installer_prefix()
    batch_cmd = (
        pref
        + 'echo "===OF_PROBE==="; sh "$NI" probe; '
        + 'echo "===OF_LIST==="; sh "$NI" list; '
        + 'echo "===OF_XRAY==="; [ -f /usr/local/etc/xray/config.json ] && echo 1 || echo 0; '
        + 'for d in /etc/openflux-node/*; do [ -d "$d" ] || continue; c=$(basename "$d"); '
        + 'echo "===OF_SHOW:$c==="; printf "channel=%s\\n" "$c" | sh "$NI" show || true; done'
    )
    raw = ssh_run(h, p, u, batch_cmd, timeout=35)
    sections: dict[str, list[str]] = {}
    cur_sec = ""
    for line in raw.splitlines():
        if line.startswith("===OF_") and line.endswith("==="):
            cur_sec = line[3:-3]
            sections.setdefault(cur_sec, [])
        elif cur_sec:
            sections[cur_sec].append(line)

    probe = _parse_last_json("\n".join(sections.get("OF_PROBE") or []))
    listed = _parse_last_json("\n".join(sections.get("OF_LIST") or []))
    has_xray = ("\n".join(sections.get("OF_XRAY") or []).strip() == "1")

    channels_out = []
    for ch in listed.get("channels") or []:
        cname = str(ch.get("channel") or "")
        if not _CHAN_RE.match(cname):
            continue
        show_raw = "\n".join(sections.get(f"OF_SHOW:{cname}") or [])
        info = _parse_last_json(show_raw) if show_raw.strip() else {}
        key = str(info.get("key") or "")
        cport = int(info.get("port") or ch.get("port") or 0)
        transports = list(info.get("transports") or [])
        ctx = str(info.get("context") or "")
        link = ""
        if key and cport:
            try:
                node_lbl = clean_node_name(f"OpenFlux-{srv.get('id') or h}-{cname}" if cname != "main" else f"OpenFlux-{srv.get('id') or h}")
                link = make_link(node_lbl, h, cport, key, ctx, transports, negotiate=True)
            except Exception:
                pass
        channels_out.append({
            "channel": cname,
            "state": info.get("state") or ch.get("state"),
            "port": cport,
            "mode": info.get("mode") or "l4",
            "context": ctx,
            "transports": transports,
            "link": link,
        })
    return {
        "probe": probe,
        "core": listed.get("core") or probe.get("core") or "",
        "autoupdate": bool(listed.get("autoupdate", False)),
        "has_xray": has_xray,
        "channels": channels_out,
    }


def _sync_local_matching_channel(host: str, cport: int, link: str) -> list[str]:
    updated = []
    target_dial = f"{host}:{cport}"
    if not OF_NODES_DIR.is_dir():
        return updated
    parsed = parse_link(link)
    for d in sorted(OF_NODES_DIR.iterdir()):
        if not d.is_dir():
            continue
        info = parse_local_node(d)
        if info.get("direct_dial") == target_dial:
            local_install_parsed(d.name, parsed, enable=info.get("active", True))
            updated.append(d.name)
    return updated


_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_CUPS_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36"
_AVITO_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0"
_CUPS_ROOM_RE = re.compile(r'data-room="\{&quot;uuid&quot;:\s*&quot;([0-9a-f-]{36})&quot;')


def _pack_rooms_v2(room_ids: list[str]) -> str:
    raw = json.dumps({"v": 2, "rooms": room_ids}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unpack_rooms_count(packed: str) -> int | None:
    s = (packed or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]{8,4096}$", s):
        return None
    pad = "=" * ((4 - len(s) % 4) % 4)
    try:
        obj = json.loads(base64.urlsafe_b64decode((s + pad).encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if isinstance(obj, list) and obj:
        return len(obj)
    if isinstance(obj, dict) and isinstance(obj.get("rooms"), list) and obj["rooms"]:
        return len(obj["rooms"])
    return None


def _normalize_rooms_value(carrier: str, raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if _unpack_rooms_count(s):
        return s
    if "rooms=" in s:
        m = re.search(r"[?&]rooms=([A-Za-z0-9_-]{8,4096})", s)
        if m and _unpack_rooms_count(m.group(1)):
            return m.group(1)
    if carrier == "cupsonline":
        ids = list(dict.fromkeys(_UUID_RE.findall(s)))
        if not ids:
            raise ValueError("cups.online: вставь packed-строку, ссылки с ?room=... или UUID комнат (или нажми «Создать»)")
        return _pack_rooms_v2(ids)
    # avito: accept comma/space/newline separated room URLs or room IDs
    tokens = [t.strip() for t in re.split(r"[\s,;]+", s) if t.strip()]
    ids = []
    for tok in tokens:
        if tok.startswith("http"):
            part = tok.rstrip("/").rsplit("/", 1)[-1].split("?", 1)[0]
            if re.match(r"^[A-Za-z0-9_-]{6,64}$", part):
                ids.append(part)
        elif re.match(r"^[A-Za-z0-9_-]{6,64}$", tok):
            ids.append(tok)
    ids = list(dict.fromkeys(ids))
    if len(ids) < 2:
        raise ValueError("Avito Code: нужна packed-строка или минимум 2 ID/ссылки комнат (tx+rx)")
    return _pack_rooms_v2(ids)


def _normalize_transport_url(carrier: str, raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if "\n" in val or "\r" in val:
        if carrier not in ("cupsonline", "avito"):
            raise ValueError(f"Некорректное значение транспорта {carrier}")
    if carrier == "mailru" and not val.startswith("http") and re.match(r"^[A-Za-z0-9_-]{2,64}/[A-Za-z0-9_-]{2,128}$", val):
        return f"https://cloud.mail.ru/public/{val}"
    if carrier in ("cupsonline", "avito"):
        return _normalize_rooms_value(carrier, val)
    return val


def create_cups_rooms(count: int = 8) -> str:
    n = min(max(int(count or 8), 1), 16)
    ids: list[str] = []
    last_err = ""
    for i in range(n):
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        req = urllib.request.Request(
            "https://interview.cups.online/live-coding/",
            headers={
                "User-Agent": _CUPS_UA,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "ru-RU,ru;q=0.9",
            },
        )
        try:
            with opener.open(req, timeout=15) as resp:
                html = resp.read().decode("utf-8", errors="replace")
            m = _CUPS_ROOM_RE.search(html)
            if m:
                ids.append(m.group(1))
            else:
                last_err = "на странице cups.online не найден uuid комнаты"
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}"
            if e.code in (403, 429) and not ids:
                raise RuntimeError("cups.online временно ограничил создание комнат (403/429), попробуй позже")
            if e.code in (403, 429):
                break
        except Exception as e:
            last_err = str(e)
        if i < n - 1:
            time.sleep(0.45)
    ids = list(dict.fromkeys(ids))
    if not ids:
        raise RuntimeError(f"Не удалось создать комнаты cups.online: {last_err or 'неизвестная ошибка'}")
    return _pack_rooms_v2(ids)


def create_avito_rooms(count: int = 8, cookies: str = "") -> str:
    pairs = min(max(int(count or 8), 1), 12)
    total = pairs * 2
    ids: list[str] = []
    last_err = ""
    ck = (cookies or "").strip()
    for i in range(total):
        headers = {
            "User-Agent": _AVITO_UA,
            "Origin": "https://code.avito.ru",
            "Referer": "https://code.avito.ru/",
        }
        if ck:
            headers["Cookie"] = ck
        req = urllib.request.Request("https://code.avito.ru/web/1/code/room", data=b"", headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            rid = str(((data.get("room") or {}).get("id")) or "").strip()
            if rid:
                ids.append(rid)
            else:
                last_err = "пустой id комнаты"
        except urllib.error.HTTPError as e:
            body_e = e.read().decode("utf-8", errors="replace")[:200]
            last_err = f"HTTP {e.code}: {body_e}"
            if e.code in (401, 403) and "AUTH_REQUIRED" in body_e and len(ids) < 2:
                raise ValueError("Avito Code требует авторизованные cookies с code.avito.ru (вставь строку Cookie из браузера или готовые ID комнат)")
            if e.code in (401, 403, 429) and len(ids) >= 2:
                break
            if not ids:
                raise RuntimeError(f"Avito Code вернул {last_err}")
        except Exception as e:
            last_err = str(e)
            if len(ids) >= 2:
                break
        if i < total - 1:
            time.sleep(0.3)
    ids = list(dict.fromkeys(ids))
    if len(ids) < 2:
        raise RuntimeError(f"Не удалось создать пару комнат Avito Code: {last_err or 'неизвестная ошибка'}")
    return _pack_rooms_v2(ids)


def _build_transports_cfg(transports: dict) -> list[str]:
    lines = []
    for k in ("boards", "vyandex", "yandex", "mailru", "telemost", "avito", "cupsonline"):
        val = _normalize_transport_url(k, str((transports or {}).get(k) or ""))
        if val:
            lines.append(f"{k}={val}")
    return lines


def _clean_cookie_header(raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if "\r" in val or "\n" in val:
        raise ValueError("Некорректный формат Cookie (содержит переносы строк)")
    if len(val) > 65536:
        raise ValueError("Строка Cookie слишком длинная (>64 КБ)")
    return val


def _cookie_file_path(service: str) -> Path:
    svc = (service or "").strip().lower()
    if svc not in _COOKIE_SERVICES:
        raise ValueError(f"Неизвестный сервис cookie: {service!r}")
    return OF_COOKIES_DIR / f"{svc}.txt"


def get_service_cookie(service: str) -> str:
    p = _cookie_file_path(service)
    if not p.is_file():
        return ""
    try:
        return p.read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return ""


def get_cookie_status() -> dict[str, bool]:
    return {svc: bool(get_service_cookie(svc)) for svc in _COOKIE_SERVICES}


def save_service_cookies(cookies_map: dict) -> dict[str, bool]:
    if not isinstance(cookies_map, dict):
        raise ValueError("Ожидался объект cookies")
    updates: list[tuple[str, str]] = []
    for svc in _COOKIE_SERVICES:
        if svc not in cookies_map:
            continue
        cleaned = _clean_cookie_header(cookies_map.get(svc) or "")
        if cleaned:
            updates.append((svc, cleaned))
    if updates:
        OF_COOKIES_DIR.mkdir(parents=True, exist_ok=True)
        os.chown(OF_COOKIES_DIR, 0, 0)
        os.chmod(OF_COOKIES_DIR, 0o700)
        for svc, cleaned in updates:
            target = _cookie_file_path(svc)
            tmp = target.with_suffix(".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, cleaned.encode("utf-8"))
            finally:
                os.close(fd)
            os.chown(tmp, 0, 0)
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
    return get_cookie_status()


def _safe_doc_slug(channel_name: str = "openflux") -> str:
    base = re.sub(r"[^a-z0-9_-]+", "-", (channel_name or "openflux").strip().lower()).strip("-_")[:20] or "openflux"
    return f"{base}-{secrets.token_hex(3)}"


def _clean_share_url(raw_url: str, keep_query: bool = False) -> str:
    parts = urllib.parse.urlsplit(str(raw_url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise RuntimeError(f"Некорректная ссылка сервиса: {raw_url!r}")
    if keep_query:
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


def _direct_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _create_telemost_conference(cookie: str) -> dict:
    ck = _clean_cookie_header(cookie)
    if not ck:
        raise ValueError("Нет сессии Яндекс — войдите в Яндекс в браузере (через плагин) или вставьте Cookie вручную")
    opener = _direct_opener()
    req = urllib.request.Request(
        "https://cloud-api.yandex.ru/telemost_front/v2/telemost/conferences?next_gen_media_platform_allowed=true",
        data=b"{}",
        headers={
            "Origin": "https://telemost.yandex.ru",
            "Referer": "https://telemost.yandex.ru/",
            "Content-Type": "application/json",
            "Client-Instance-Id": str(uuid.uuid4()),
            "Idempotency-Key": str(uuid.uuid4()),
            "X-Telemost-Client-Version": "211.2.0",
            "User-Agent": _TELEMOST_UA,
            "Cookie": ck,
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise ValueError("Яндекс не принял сессию (401/403). Войдите в Яндекс через браузерный плагин или обновите Cookie вручную")
        body_e = e.read().decode("utf-8", errors="replace")[:200]
        raise RuntimeError(f"Телемост вернул HTTP {e.code}: {body_e}")
    except Exception as e:
        raise RuntimeError(f"Ошибка запроса к Телемосту: {e}")

    raw_uri = str(data.get("uri") or data.get("conference_uri") or data.get("join_url") or data.get("link") or "").strip()
    if not raw_uri:
        raise RuntimeError("Телемост не вернул ссылку на конференцию")
    clean = _clean_share_url(raw_uri, keep_query=False)
    if not re.match(r"^https://telemost\.yandex\.ru/j/[0-9]{6,32}$", clean):
        raise RuntimeError(f"Телемост вернул неожиданный адрес: {clean}")
    return {"url": clean}


def _create_mailru_document(channel_name: str, cookie: str) -> dict:
    ck = _clean_cookie_header(cookie)
    if not ck:
        raise ValueError("Нет сессии Mail.ru — войдите в Mail.ru в браузере (через плагин) или вставьте Cookie вручную")
    opener = _direct_opener()
    base_headers = {
        "User-Agent": _CUPS_UA,
        "Origin": "https://cloud.mail.ru",
        "Referer": "https://cloud.mail.ru/home",
        "Cookie": ck,
    }

    def _post_raw(url: str, data: bytes, extra_headers: dict | None = None) -> dict:
        hdrs = dict(base_headers)
        if extra_headers:
            hdrs.update(extra_headers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
        try:
            with opener.open(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise ValueError("Mail.ru не принял сессию (401/403). Войдите в Mail.ru через браузерный плагин или обновите Cookie вручную")
            body_e = e.read().decode("utf-8", errors="replace")[:200]
            raise RuntimeError(f"Mail.ru ({url.rsplit('/', 1)[-1]}) вернул HTTP {e.code}: {body_e}")
        try:
            return json.loads(raw or "{}")
        except Exception:
            raise RuntimeError(f"Mail.ru ({url.rsplit('/', 1)[-1]}) вернул не-JSON ответ")

    csrf_json = _post_raw("https://cloud.mail.ru/api/v2/tokens/csrf", b"")
    token = str(((csrf_json.get("body") or {}).get("token") if isinstance(csrf_json.get("body"), dict) else "") or csrf_json.get("token") or "").strip()
    if not token:
        raise ValueError("Не удалось получить CSRF-токен Mail.ru — возможно, сессия истекла (войдите через плагин или обновите Cookie)")

    def _form_post(url: str, params: dict) -> dict:
        payload = urllib.parse.urlencode({**params, "token": token, "api": "2"}).encode("utf-8")
        return _post_raw(url, payload, {"Content-Type": "application/x-www-form-urlencoded"})

    # Ensure /openflux folder exists (ignore conflict/exists)
    try:
        _form_post("https://cloud.mail.ru/api/v2/folder/add", {"home": "/openflux", "conflict": "strict"})
    except RuntimeError:
        pass

    doc_name = f"{_safe_doc_slug(channel_name)}.docx"
    doc_payload = json.dumps({"home": "/openflux", "name": doc_name, "token": token}).encode("utf-8")
    doc_json = _post_raw(
        "https://cloud.mail.ru/api/v4/document/create",
        doc_payload,
        {"Content-Type": "application/json", "X-CSRF-Token": token},
    )
    doc_body = doc_json.get("body") if isinstance(doc_json.get("body"), dict) else {}
    doc_home = str(doc_body.get("home") or doc_body.get("path") or doc_json.get("home") or f"/openflux/{doc_name}").strip()

    pub_json = _form_post("https://cloud.mail.ru/api/v2/file/publish", {"home": doc_home})
    pub_body = pub_json.get("body")
    if isinstance(pub_body, str):
        weblink = pub_body.strip()
    elif isinstance(pub_body, dict):
        weblink = str(pub_body.get("weblink") or "").strip()
    else:
        weblink = str(pub_json.get("weblink") or "").strip()
    if not weblink:
        raise RuntimeError("Mail.ru не вернул публичную ссылку (weblink) после file/publish")

    wl_res = _form_post("https://cloud.mail.ru/api/v2/weblinks/writable", {"weblink": weblink})
    if wl_res.get("status") not in (None, 200):
        raise RuntimeError(f"Mail.ru weblinks/writable вернул статус {wl_res.get('status')}")

    _form_post("https://cloud.mail.ru/api/v2/r7/edit", {"home": doc_home})
    clean_wl = weblink.lstrip("/")
    return {"url": f"https://cloud.mail.ru/public/{clean_wl}"}


def _create_vyandex_document(channel_name: str, cookie: str) -> dict:
    ck = _clean_cookie_header(cookie)
    if not ck:
        raise ValueError("Нет сессии Яндекс — войдите в Яндекс в браузере (через плагин) или вставьте Cookie вручную")
    opener = _direct_opener()
    base_headers = {
        "User-Agent": _YDISK_UA,
        "Cookie": ck,
    }

    page_req = urllib.request.Request("https://disk.yandex.ru/client/disk", headers=base_headers, method="GET")
    try:
        with opener.open(page_req, timeout=20) as resp:
            final_url = resp.geturl() or ""
            html = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise ValueError("Яндекс.Диск не принял сессию (401/403). Войдите в Яндекс через браузерный плагин или обновите Cookie вручную")
        raise RuntimeError(f"Яндекс.Диск вернул HTTP {e.code}")
    if "passport.yandex" in final_url or "showcaptcha" in final_url:
        raise ValueError("Яндекс.Диск запросил вход или капчу — войдите в Яндекс в браузере (через плагин) и обновите Cookie")

    m = re.search(r'<script[^>]*id=["\']preloaded-data["\'][^>]*>(.*?)</script>', html, re.S | re.I)
    if not m:
        raise ValueError("На странице Яндекс.Диска не найден preloaded-data — проверьте вход в Яндекс через плагин или Cookie")
    try:
        cfg = (json.loads(m.group(1).strip()) or {}).get("config") or {}
    except Exception:
        raise RuntimeError("Не удалось разобрать preloaded-data со страницы Яндекс.Диска")
    sk = str(cfg.get("sk") or "").strip()
    sk_ext = str(cfg.get("skExternal") or "").strip()
    id_client = str(cfg.get("idClient") or "").strip()
    if not sk or not sk_ext:
        raise ValueError("В Яндекс.Диске отсутствуют ключи сессии (sk/skExternal) — войдите в Яндекс через плагин или обновите Cookie")

    def _call(method: str, params: dict):
        body = json.dumps({
            "sk": sk,
            "connection_id": id_client,
            "apiMethod": method,
            "requestParams": params,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"https://disk.yandex.ru/models-v2?m={urllib.parse.quote(method, safe='/')}",
            data=body,
            headers={
                **base_headers,
                "Content-Type": "application/json",
                "Origin": "https://disk.yandex.ru",
                "Referer": "https://disk.yandex.ru/client/disk",
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=20) as r:
                raw = r.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise ValueError("Яндекс.Диск отклонил сессию (401/403). Обновите вход через плагин или Cookie")
            raise RuntimeError(f"{method}: HTTP {e.code}")
        j = json.loads(raw or "null") if raw else None
        if isinstance(j, dict) and j.get("error"):
            err_obj = j["error"]
            detail = (err_obj.get("title") or err_obj.get("code")) if isinstance(err_obj, dict) else str(err_obj)
            raise RuntimeError(f"{method}: {detail}")
        return j

    def _info(path: str) -> dict | None:
        r = _call("mpfs/bulk-resource-info", {"ids": [path]})
        return r[0] if isinstance(r, list) and r else None

    folder = _info("/disk/openflux")
    if not folder:
        _call("mpfs/mkdir", {"path": "/disk/openflux"})
    elif folder.get("type") != "dir":
        raise RuntimeError("На Яндекс.Диске уже есть файл openflux, а нужна папка")

    doc_name = _safe_doc_slug(channel_name)
    doc_path = f"/disk/openflux/{doc_name}.docx"
    file_obj = _info(doc_path)
    if not file_obj:
        edit_url = (
            "https://disk.yandex.ru/editnew/docx/disk/openflux?sk="
            + urllib.parse.quote(sk_ext, safe="")
            + "&filename="
            + urllib.parse.quote(doc_name, safe="")
        )
        edit_req = urllib.request.Request(edit_url, headers={**base_headers, "Referer": "https://disk.yandex.ru/client/disk"}, method="GET")
        try:
            with opener.open(edit_req, timeout=20) as er:
                er.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Создание документа на Яндекс.Диске вернуло HTTP {e.code}")
        for _ in range(30):
            file_obj = _info(doc_path)
            if file_obj:
                break
            time.sleep(0.5)

    if not file_obj or not isinstance(file_obj.get("meta"), dict):
        raise RuntimeError("Документ не появился на Яндекс.Диске после создания")

    _call("mpfs/set-public", {"path": doc_path, "type": "file", "allowDefaultSettingsAvailable": True})
    res_id = file_obj["meta"].get("resource_id")
    if not res_id:
        raise RuntimeError("У документа Яндекс.Диска отсутствует resource_id")
    _call("mpfs/office-set-access-state", {"resourceId": res_id, "accessState": "all"})

    file_obj = _info(doc_path)
    meta = (file_obj or {}).get("meta") or {}
    share_url = str(meta.get("office_online_sharing_url") or "").strip()
    if not share_url or meta.get("office_access_state") != "all":
        raise RuntimeError("Не удалось открыть редактирование документа по ссылке на Яндекс.Диске")
    return {"url": _clean_share_url(share_url, keep_query=False)}


def _create_yandex_board(channel_name: str, cookie: str) -> dict:
    ck = _clean_cookie_header(cookie)
    if not ck:
        raise ValueError("Нет сессии Яндекс — войдите в Яндекс в браузере (через плагин) или вставьте Cookie вручную")
    doc_name = _safe_doc_slug(channel_name)
    headers = {"User-Agent": _AVITO_UA, "Cookie": ck}
    # Reuse a single TLS connection: boards.yandex.ru drops rapid consecutive handshakes.
    conn = http.client.HTTPSConnection("boards.yandex.ru", 443, timeout=30)
    try:
        def _req(method: str, path: str, body: bytes | None = None, extra: dict | None = None) -> tuple[int, str, bytes]:
            hdrs = dict(headers)
            if extra:
                hdrs.update(extra)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, str(resp.getheader("Location") or ""), resp.read()

        st, loc, raw = _req("GET", "/cabinet/")
        if st in (401, 403) or (st in (301, 302, 303, 307, 308) and "passport.yandex" in loc):
            raise ValueError("Яндекс.Доски запросили вход (401/403). Войдите в Яндекс через браузерный плагин или обновите Cookie вручную")
        if st >= 400:
            raise RuntimeError(f"Яндекс.Доски /cabinet/ вернул HTTP {st}")
        html = raw.decode("utf-8", errors="replace")

        def _tok(name: str) -> str:
            m = re.search(name + r"""\s*[=:]\s*["']([^"']+)""", html)
            return m.group(1) if m else ""

        state = {"csrf": _tok("whiteboard_csrf_token"), "token": _tok("whiteboard_client_token")}
        if not state["csrf"]:
            raise ValueError("На странице Яндекс.Досок не найден whiteboard_csrf_token — войдите в Яндекс через плагин или обновите Cookie")

        def _call(action_name: str, payload: dict) -> dict:
            if state["token"]:
                payload["token"] = state["token"]
            payload["csrf"] = state["csrf"]
            content = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
            req_body = json.dumps({"action": action_name, "content": content}).encode("utf-8")
            cst, _, craw = _req(
                "POST",
                "/api",
                body=req_body,
                extra={
                    "Content-Type": "application/json",
                    "Origin": "https://boards.yandex.ru",
                    "Referer": "https://boards.yandex.ru/cabinet/",
                },
            )
            if cst in (401, 403):
                raise ValueError("Яндекс.Доски отклонили сессию (401/403). Обновите вход через плагин или Cookie")
            if cst >= 400:
                raise RuntimeError(f"Яндекс.Доски ({action_name}) вернул HTTP {cst}")
            j = json.loads((craw or b"{}").decode("utf-8", errors="replace"))
            if j.get("csrf"):
                state["csrf"] = j["csrf"]
            if j.get("error"):
                raise RuntimeError(f"Яндекс.Доски ({action_name}): {j['error']}")
            return j

        board = _call("make-whiteboard", {"name": doc_name, "access_type": 10})
        bhash = str(board.get("hash") or "").strip()
        if not bhash:
            raise RuntimeError("Яндекс.Доски не вернули hash созданной доски")
        props = dict(board.get("properties") or {})
        props["guest_mode"] = True
        props["guest_role"] = 1
        upd = _call("update-dashboard-presentation", {"media": bhash, "properties": props})
        if upd.get("result") is not True:
            raise RuntimeError("Не удалось открыть гостевое редактирование Яндекс.Доски")
        return {"url": f"https://boards.yandex.ru/whiteboard/?hash={bhash}"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def carrier_create(carrier: str, channel_name: str = "openflux", cookie: str = "") -> dict:
    c = (carrier or "").strip().lower()
    if c == "cupsonline":
        packed = create_cups_rooms(8)
        return {"url": packed, "count": _unpack_rooms_count(packed) or 8}
    if c == "avito":
        ck = _clean_cookie_header(cookie) or get_service_cookie("avito")
        packed = create_avito_rooms(8, ck)
        return {"url": packed, "count": _unpack_rooms_count(packed) or 0}
    if c == "telemost":
        ck = _clean_cookie_header(cookie) or get_service_cookie("yandex")
        return _create_telemost_conference(ck)
    if c == "mailru":
        ck = _clean_cookie_header(cookie) or get_service_cookie("mailru")
        return _create_mailru_document(channel_name, ck)
    if c in ("vyandex", "yandex"):
        ck = _clean_cookie_header(cookie) or get_service_cookie("yandex")
        return _create_vyandex_document(channel_name, ck)
    if c == "boards":
        ck = _clean_cookie_header(cookie) or get_service_cookie("yandex")
        return _create_yandex_board(channel_name, ck)
    raise ValueError(f"Неизвестный транспорт для автосоздания: {carrier!r}")


def _cookie_header_to_jar(cookie_header: str) -> dict[str, str]:
    jar: dict[str, str] = {}
    for part in _clean_cookie_header(cookie_header).split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            jar[k] = v.strip()
    return jar


def vps_set_cookies(server_id: str, channel: str, document_url: str, cookie_header: str = "") -> dict:
    sid = str(server_id or "").strip()
    srv = next((x for x in load_servers() if x.get("id") == sid), None)
    if not srv:
        raise ValueError(f"Сервер {sid!r} не найден")
    ch = str(channel or "").strip().lower()
    if not _CHAN_RE.match(ch):
        raise ValueError("Некорректное имя канала")
    doc_url = str(document_url or "").strip()
    parts = urllib.parse.urlsplit(doc_url)
    if parts.scheme != "https" or not parts.netloc:
        raise ValueError(f"Некорректный URL документа: {document_url!r}")
    svc = "mailru" if "cloud.mail.ru" in parts.netloc.lower() else "yandex"
    ck_raw = _clean_cookie_header(cookie_header) or get_service_cookie(svc)
    if not ck_raw:
        label = "Mail.ru" if svc == "mailru" else "Яндекс"
        raise ValueError(f"Нет сессии {label} — подхватите её через браузерный плагин или вставьте Cookie вручную")
    jar = _cookie_header_to_jar(ck_raw)
    if not jar:
        raise ValueError("Строка Cookie не содержит пар name=value")
    payload_json = json.dumps({doc_url: jar}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.b64encode(payload_json).decode("ascii")
    if len(b64) > 65536:
        raise ValueError("Размер cookies превышает лимит node-install.sh (64 КБ)")
    h, p, u = validate_ssh_target(srv["host"], srv["port"], srv["user"])
    pref = _remote_installer_prefix()
    res = _parse_last_json(
        ssh_run(h, p, u, pref + 'sh "$NI" set-cookies', stdin_data=f"channel={ch}\ncookies={b64}\n", timeout=45)
    )
    if not res.get("ok"):
        raise RuntimeError(res.get("error") or str(res))
    return {
        "ok": True,
        "channel": ch,
        "document_url": doc_url,
        "service": svc,
        "merged": bool(res.get("merged", False)),
        "cookie_count": len(jar),
    }


def handle_openflux(action: str, req: dict, lock: threading.Lock) -> dict | None:
    if action == "of_overview":
        pubkey = OF_SSH_PUB.read_text(encoding="utf-8").strip() if OF_SSH_PUB.is_file() else ""
        locals_list = [parse_local_node(d) for d in sorted(OF_NODES_DIR.iterdir()) if d.is_dir()] if OF_NODES_DIR.is_dir() else []
        locals_list = [x for x in locals_list if x]
        return {
            "ok": True,
            "pubkey": pubkey,
            "servers": load_servers(),
            "locals": locals_list,
            "cookie_status": get_cookie_status(),
        }

    if action == "of_server_save":
        sid = re.sub(r"[^a-z0-9-]", "-", str(req.get("id") or req.get("name") or req.get("host") or "").lower()).strip("-")[:32]
        name = str(req.get("name") or req.get("host") or "").strip()[:48]
        host, port, user = validate_ssh_target(req.get("host") or "", int(req.get("port") or 22), req.get("user") or "root")
        password = req.get("password") or None
        note = str(req.get("note") or "").strip()[:120]
        if not sid:
            sid = re.sub(r"[^a-z0-9-]", "-", host.lower()).strip("-")[:32]
        with lock:
            pref = _remote_installer_prefix()
            probe = _parse_last_json(ssh_run(host, port, user, pref + 'sh "$NI" probe', password=password, timeout=35))
            servers = load_servers()
            entry = {"id": sid, "name": name or host, "host": host, "port": port, "user": user, "note": note}
            idx = next((i for i, x in enumerate(servers) if x.get("id") == sid or (x.get("host") == host and int(x.get("port") or 22) == port)), None)
            if idx is not None:
                servers[idx] = entry
            else:
                servers.append(entry)
            save_servers(servers)
            nft_sync()
        return {"ok": True, "server": entry, "probe": probe}

    if action == "of_server_delete":
        sid = str(req.get("id") or "").strip()
        with lock:
            save_servers([x for x in load_servers() if x.get("id") != sid])
            nft_sync()
        return {"ok": True}

    if action == "of_vps_scan":
        sid = str(req.get("id") or "").strip()
        srv = next((x for x in load_servers() if x.get("id") == sid), None)
        if not srv:
            raise ValueError(f"Сервер {sid!r} не найден")
        with lock:
            scan = vps_scan_server(srv)
        return {"ok": True, "server": srv, **scan}

    if action == "of_vps_create":
        sid = str(req.get("server_id") or "").strip()
        srv = next((x for x in load_servers() if x.get("id") == sid), None)
        if not srv:
            raise ValueError(f"Сервер {sid!r} не найден")
        channel = str(req.get("channel") or "").strip().lower()
        if not _CHAN_RE.match(channel):
            raise ValueError("Имя канала: латиница a-z, цифры 0-9 и дефис (1–31)")
        mode = str(req.get("mode") or "l4").strip().lower()
        if mode not in ("l4", "l3"):
            raise ValueError("Режим должен быть l4 или l3")
        port_req = req.get("port")
        tr_lines = _build_transports_cfg(req.get("transports") or {})
        key = secrets.token_hex(32)
        h, p, u = validate_ssh_target(srv["host"], srv["port"], srv["user"])
        with lock:
            pref = _remote_installer_prefix()
            if not port_req:
                scan = vps_scan_server(srv)
                used_p = {int(c.get("port") or 0) for c in scan.get("channels") or []}
                cport = next(cp for cp in range(8445, 8499) if cp not in used_p)
            else:
                cport = int(port_req)
                if not (1024 <= cport <= 65535):
                    raise ValueError("Порт канала должен быть 1024–65535")
            cfg_lines = [f"channel={channel}", f"key={key}", f"port={cport}", f"mode={mode}", "autoupdate=yes"] + tr_lines
            res = _parse_last_json(ssh_run(h, p, u, pref + 'sh "$NI" apply', stdin_data="\n".join(cfg_lines) + "\n", timeout=90))
            if not res.get("ok"):
                raise RuntimeError(res.get("error") or str(res))
            scan = vps_scan_server(srv)
        return {"ok": True, "created": res, **scan}

    if action == "of_vps_set_transports":
        sid = str(req.get("server_id") or "").strip()
        srv = next((x for x in load_servers() if x.get("id") == sid), None)
        if not srv:
            raise ValueError(f"Сервер {sid!r} не найден")
        channel = str(req.get("channel") or "").strip().lower()
        if not _CHAN_RE.match(channel):
            raise ValueError("Некорректное имя канала")
        tr_lines = _build_transports_cfg(req.get("transports") or {})
        if not tr_lines:
            raise ValueError("Укажи хотя бы один транспорт (Яндекс.Доска, Документ, Mail.ru и т.д.)")
        h, p, u = validate_ssh_target(srv["host"], srv["port"], srv["user"])
        with lock:
            pref = _remote_installer_prefix()
            cfg_lines = [f"channel={channel}"] + tr_lines
            res = _parse_last_json(ssh_run(h, p, u, pref + 'sh "$NI" set-transports', stdin_data="\n".join(cfg_lines) + "\n", timeout=45))
            if not res.get("ok"):
                raise RuntimeError(res.get("error") or str(res))
            scan = vps_scan_server(srv)
            ch_obj = next((c for c in scan["channels"] if c["channel"] == channel), None)
            synced = _sync_local_matching_channel(h, int(ch_obj["port"]), ch_obj["link"]) if (ch_obj and ch_obj.get("link")) else []
        return {"ok": True, "updated": res, "synced_locals": synced, **scan}

    if action == "of_vps_remove":
        sid = str(req.get("server_id") or "").strip()
        srv = next((x for x in load_servers() if x.get("id") == sid), None)
        if not srv:
            raise ValueError(f"Сервер {sid!r} не найден")
        channel = str(req.get("channel") or "").strip().lower()
        if not _CHAN_RE.match(channel):
            raise ValueError("Некорректное имя канала")
        h, p, u = validate_ssh_target(srv["host"], srv["port"], srv["user"])
        with lock:
            pref = _remote_installer_prefix()
            res = _parse_last_json(ssh_run(h, p, u, pref + f'sh "$NI" remove {channel}', timeout=30))
        return {"ok": True, "removed": res}

    if action == "of_local_install":
        link = str(req.get("link") or "").strip()
        sid = str(req.get("server_id") or "").strip()
        channel = str(req.get("channel") or "").strip().lower()
        enable = bool(req.get("enable", True))
        with lock:
            if not link and sid and channel:
                srv = next((x for x in load_servers() if x.get("id") == sid), None)
                if not srv:
                    raise ValueError(f"Сервер {sid!r} не найден")
                scan = vps_scan_server(srv)
                ch_obj = next((c for c in scan["channels"] if c["channel"] == channel), None)
                if not ch_obj or not ch_obj.get("link"):
                    raise RuntimeError(f"Канал {channel} не найден на сервере")
                link = ch_obj["link"]
            parsed = parse_link(link)
            raw_name = str(req.get("name") or parsed["config"].get("name") or "OpenFlux").strip()
            info = local_install_parsed(raw_name, parsed, enable=enable)
        return {"ok": True, "local": info}

    if action == "of_local_toggle":
        name = clean_node_name(str(req.get("name") or ""))
        en = bool(req.get("enabled", True))
        unit = f"openflux-client@{name}"
        with lock:
            if en:
                _run(["systemctl", "enable", unit], timeout=10)
                rc, _, err = _run(["systemctl", "restart", unit], timeout=15)
                if rc != 0:
                    raise RuntimeError(f"Не удалось запустить {unit}: {err}")
            else:
                _run(["systemctl", "stop", unit], timeout=10)
                _run(["systemctl", "disable", unit], timeout=10)
        return {"ok": True}

    if action == "of_local_delete":
        name = clean_node_name(str(req.get("name") or ""))
        unit = f"openflux-client@{name}"
        with lock:
            _run(["systemctl", "stop", unit], timeout=10)
            _run(["systemctl", "disable", unit], timeout=10)
            shutil.rmtree(OF_NODES_DIR / name, ignore_errors=True)
            shutil.rmtree(OF_STATE_DIR / name, ignore_errors=True)
            nft_sync()
        return {"ok": True}

    if action == "of_qr_svg":
        text_v = str(req.get("text") or "").strip()
        if not text_v or len(text_v) > 4096:
            raise ValueError("Пустой или слишком длинный текст для QR")
        rc, out, err = _run(["/usr/bin/qrencode", "-t", "SVG", "-m", "2", "-o", "-"], timeout=5, stdin_data=text_v)
        if rc != 0:
            raise RuntimeError(f"qrencode error: {err}")
        return {"ok": True, "svg": out}

    if action == "of_rooms_create":
        carrier = str(req.get("carrier") or "").strip().lower()
        count = int(req.get("count") or 8)
        cookies = str(req.get("cookies") or "").strip()
        if carrier == "cupsonline":
            packed = create_cups_rooms(count)
        elif carrier == "avito":
            packed = create_avito_rooms(count, cookies or get_service_cookie("avito"))
        else:
            raise ValueError(f"Генерация комнат поддерживается только для cupsonline и avito (получено: {carrier!r})")
        return {"ok": True, "carrier": carrier, "rooms": packed, "count": _unpack_rooms_count(packed) or 0}

    if action == "of_cookies_save":
        raw_map = req.get("cookies") if isinstance(req.get("cookies"), dict) else req
        with lock:
            status = save_service_cookies(raw_map)
        return {"ok": True, "cookie_status": status}

    if action == "of_carrier_create":
        carrier = str(req.get("carrier") or "").strip().lower()
        channel_name = str(req.get("channel_name") or req.get("channel") or "openflux").strip()
        cookie = str(req.get("cookie") or "").strip()
        res = carrier_create(carrier, channel_name=channel_name, cookie=cookie)
        if cookie and req.get("save_cookie", True):
            svc = "mailru" if carrier == "mailru" else ("avito" if carrier == "avito" else ("yandex" if carrier in ("telemost", "boards", "vyandex", "yandex") else ""))
            if svc:
                with lock:
                    save_service_cookies({svc: cookie})
        return {"ok": True, "carrier": carrier, **res, "cookie_status": get_cookie_status()}

    if action == "of_vps_set_cookies":
        sid = str(req.get("server_id") or "").strip()
        channel = str(req.get("channel") or "").strip().lower()
        doc_url = str(req.get("document_url") or req.get("url") or "").strip()
        ck_hdr = str(req.get("cookie_header") or req.get("cookie") or "").strip()
        with lock:
            res = vps_set_cookies(sid, channel, doc_url, ck_hdr)
        return res

    return None
