#!/usr/bin/env python3
"""dnsmasq dhcp-script: records Option 55 / Option 60 / hostname per MAC for mihomo-panel."""
from __future__ import annotations

import fcntl
import json
import os
import pwd
import sys
import time
from pathlib import Path

OUT_FILE = Path("/var/lib/mihomo/dhcp-fingerprints.json")
LOCK_FILE = Path("/var/lib/mihomo/.dhcp-fp.lock")
MAX_ENTRIES = 600


def main() -> int:
    if len(sys.argv) < 3:
        return 0
    action = sys.argv[1].strip().lower()
    if action == "init":
        return 0
    mac = (os.environ.get("DNSMASQ_MAC") or sys.argv[2] or "").strip().lower()
    if ":" not in mac or len(mac) != 17:
        return 0
    ip_s = (sys.argv[3] if len(sys.argv) > 3 else "").strip()
    host = (os.environ.get("DNSMASQ_SUPPLIED_HOSTNAME") or (sys.argv[4] if len(sys.argv) > 4 else "") or "").strip()
    if host == "*":
        host = ""
    req_opts = (os.environ.get("DNSMASQ_REQUESTED_OPTIONS") or "").strip()
    vendor_class = (os.environ.get("DNSMASQ_VENDOR_CLASS") or "").strip()
    client_id = (os.environ.get("DNSMASQ_CLIENT_ID") or "").strip()

    # Do not lose historical fingerprints on 'del' or empty events
    if action == "del" and not (req_opts or vendor_class):
        return 0

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_FILE.open("w", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        data: dict = {}
        if OUT_FILE.is_file():
            try:
                loaded = json.loads(OUT_FILE.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}

        rec = data.get(mac) if isinstance(data.get(mac), dict) else {}
        if ip_s:
            rec["ip"] = ip_s
        if host:
            rec["hostname"] = host
        if req_opts:
            rec["req_opts"] = req_opts
        if vendor_class:
            rec["vendor_class"] = vendor_class
        if client_id:
            rec["client_id"] = client_id
        rec["ts"] = int(time.time())
        rec["action"] = action
        data[mac] = rec

        if len(data) > MAX_ENTRIES:
            items = sorted(data.items(), key=lambda kv: int((kv[1] or {}).get("ts") or 0), reverse=True)
            data = dict(items[:MAX_ENTRIES])

        tmp = OUT_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o644)
        try:
            pw = pwd.getpwnam("mihomo")
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
        except Exception:
            pass
        os.replace(tmp, OUT_FILE)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        raise SystemExit(0)
