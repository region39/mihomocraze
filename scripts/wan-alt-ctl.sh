#!/bin/bash
# Manage isolated backup/field WAN namespace (wan_alt)
set -euo pipefail

NS="wan_alt"
VETH_HOST="veth-wan-host"
VETH_NS="veth-wan-ns"
HOST_IP="10.254.254.1/30"
NS_IP="10.254.254.2/30"
GW_NS="10.254.254.2"
PRIMARY_IF="${MC_WAN_PHYS_IFACE:-eth0}"
PRIMARY_SVC="${MC_PPP_SERVICE:-pppoe-rt}"
PPP_IF="${MC_PPP_IFACE:-ppp0}"
DHCP_CONF="/etc/dhcpcd-wan-alt.conf"
HOOK_SH="/usr/local/sbin/wan-alt-hook.sh"
MODE_FILE="/run/wan-alt-mode"

get_mode() {
    local m="auto"
    [ -f "$MODE_FILE" ] && m="$(cat "$MODE_FILE" 2>/dev/null || echo auto)"
    case "$m" in
        auto|primary|off) echo "$m" ;;
        *) echo "auto" ;;
    esac
}

ensure_ns() {
    if ! ip netns list | grep -qw "^${NS}"; then
        ip netns add "$NS"
    fi
    ip netns exec "$NS" ip link set lo up || true
    ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
    ip netns exec "$NS" sysctl -qw net.ipv4.conf.default.rp_filter=0

    if ! ip link show "$VETH_HOST" >/dev/null 2>&1; then
        ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
        ip link set "$VETH_NS" netns "$NS"
    elif ! ip netns exec "$NS" ip link show "$VETH_NS" >/dev/null 2>&1; then
        ip link del "$VETH_HOST" 2>/dev/null || true
        ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
        ip link set "$VETH_NS" netns "$NS"
    fi

    ip addr replace "$HOST_IP" dev "$VETH_HOST"
    ip link set "$VETH_HOST" up

    ip netns exec "$NS" ip addr replace "$NS_IP" dev "$VETH_NS"
    ip netns exec "$NS" ip link set "$VETH_NS" up

    ip netns exec "$NS" nft -f - <<'NFT'
flush ruleset
table inet wan_alt_filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        iifname "veth-wan-ns" accept
        ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 15/second burst 30 packets accept
        udp sport 67 udp dport 68 accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iifname "veth-wan-ns" oifname != "veth-wan-ns" accept
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
table ip wan_alt_nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname != "veth-wan-ns" ip saddr 10.254.254.0/30 masquerade
    }
}
NFT
}

clear_alt_default_routes() {
    while ip route del default via "$GW_NS" dev "$VETH_HOST" 2>/dev/null; do :; done
    while ip route del default dev "$VETH_HOST" 2>/dev/null; do :; done
}

normalize_ppp_metric() {
    if ip -4 route show default dev "$PPP_IF" 2>/dev/null | grep -qv " metric "; then
        ip route replace default dev "$PPP_IF" metric 50 2>/dev/null || true
        ip route del default dev "$PPP_IF" metric 0 2>/dev/null || true
    fi
}

sync_host_route() {
    local mode
    mode="$(get_mode)"
    normalize_ppp_metric
    clear_alt_default_routes
    if [ "$mode" = "off" ]; then
        return 0
    fi
    if ip netns list | grep -qw "^${NS}" && ip netns exec "$NS" ip -4 route show default | grep -q "default "; then
        if [ "$mode" = "primary" ]; then
            ip route replace default via "$GW_NS" dev "$VETH_HOST" metric 20 2>/dev/null || true
        else
            ip route replace default via "$GW_NS" dev "$VETH_HOST" metric 300 2>/dev/null || true
        fi
    fi
}

set_route_mode() {
    local m="${1:-auto}"
    case "$m" in
        auto|primary|off) ;;
        *) echo "invalid mode: $m" >&2; exit 2 ;;
    esac
    echo "$m" > "$MODE_FILE"
    ensure_ns
    sync_host_route
    status_json
}

start_dhcp_ns() {
    local ifc="$1"
    ip netns exec "$NS" ip link set "$ifc" up || true
    ip netns exec "$NS" dhcpcd -x "$ifc" >/dev/null 2>&1 || true
    rm -f "/run/dhcpcd/${ifc}.pid" 2>/dev/null || true
    ip netns exec "$NS" dhcpcd -4 -L -f "$DHCP_CONF" -c "$HOOK_SH" -t 15 "$ifc" >/dev/null 2>&1 || true
    sync_host_route
}

attach_if() {
    local ifc="${1:-}"
    [ -n "$ifc" ] || { echo "missing interface" >&2; exit 1; }
    ensure_ns
    if ip link show "$ifc" >/dev/null 2>&1; then
        nmcli dev set "$ifc" managed no >/dev/null 2>&1 || true
        ip link set "$ifc" netns "$NS"
    fi
    if ip netns exec "$NS" ip link show "$ifc" >/dev/null 2>&1; then
        start_dhcp_ns "$ifc"
    fi
}

detach_if() {
    local ifc="${1:-}"
    [ -n "$ifc" ] || exit 0
    if ip netns list | grep -qw "^${NS}"; then
        ip netns exec "$NS" dhcpcd -k "$ifc" >/dev/null 2>&1 || true
        ip netns exec "$NS" dhcpcd -x "$ifc" >/dev/null 2>&1 || true
        sync_host_route
    fi
}

port_dhcp() {
    ensure_ns
    systemctl stop "$PRIMARY_SVC" || true
    sleep 0.5
    if ip link show "$PRIMARY_IF" >/dev/null 2>&1; then
        ip addr flush dev "$PRIMARY_IF" 2>/dev/null || true
        ip link set "$PRIMARY_IF" netns "$NS"
    fi
    if ! ip netns exec "$NS" ip link show "$PRIMARY_IF" >/dev/null 2>&1; then
        echo "Interface $PRIMARY_IF not found" >&2
        exit 1
    fi
    local cur
    cur="$(get_mode)"
    [ "$cur" = "off" ] && echo "auto" > "$MODE_FILE"
    start_dhcp_ns "$PRIMARY_IF"
    status_json
}

port_pppoe() {
    if ip netns list | grep -qw "^${NS}" && ip netns exec "$NS" ip link show "$PRIMARY_IF" >/dev/null 2>&1; then
        ip netns exec "$NS" dhcpcd -k "$PRIMARY_IF" >/dev/null 2>&1 || true
        ip netns exec "$NS" dhcpcd -x "$PRIMARY_IF" >/dev/null 2>&1 || true
        ip netns exec "$NS" ip addr flush dev "$PRIMARY_IF" 2>/dev/null || true
        ip netns exec "$NS" ip link set "$PRIMARY_IF" down 2>/dev/null || true
        ip netns exec "$NS" ip link set "$PRIMARY_IF" netns 1
    fi
    local cur
    cur="$(get_mode)"
    [ "$cur" = "primary" ] && echo "auto" > "$MODE_FILE"
    sync_host_route
    ip link set "$PRIMARY_IF" up 2>/dev/null || true
    systemctl start "$PRIMARY_SVC"
    for _ in 1 2 3 4 5 6 7 8; do
        if ip -4 addr show "$PPP_IF" 2>/dev/null | grep -q "inet "; then
            break
        fi
        sleep 1
    done
    status_json
}

status_json() {
    PRIMARY_IF="$PRIMARY_IF" PPP_IF="$PPP_IF" python3 - <<'PY'
import json, os, subprocess
from pathlib import Path

def run(cmd):
    return subprocess.run(cmd, text=True, capture_output=True)

primary_if = os.environ.get("PRIMARY_IF", "eth0")
ppp_if = os.environ.get("PPP_IF", "ppp0")
mode_file = Path("/run/wan-alt-mode")
route_mode = mode_file.read_text(encoding="utf-8").strip() if mode_file.is_file() else "auto"
if route_mode not in ("auto", "primary", "off"):
    route_mode = "auto"

ns_up = "wan_alt" in run(["ip", "netns", "list"]).stdout.split()
host_routes = run(["ip", "-4", "route", "show", "default"]).stdout.splitlines()
ppp_metric = None
alt_metric = None
for l in host_routes:
    parts = l.split()
    m = int(parts[parts.index("metric")+1]) if "metric" in parts else 0
    if f"dev {ppp_if}" in l:
        if ppp_metric is None or m < ppp_metric:
            ppp_metric = m
    elif "dev veth-wan-host" in l:
        alt_metric = m

ppp_def = ppp_metric is not None
alt_def = alt_metric is not None
if ppp_def and alt_def:
    active_uplink = "wan_alt" if alt_metric < ppp_metric else ppp_if
elif ppp_def:
    active_uplink = ppp_if
elif alt_def:
    active_uplink = "wan_alt"
else:
    active_uplink = "none"

port_in_ns = False
ifaces = []
if ns_up:
    br = run(["ip", "netns", "exec", "wan_alt", "ip", "-br", "addr"]).stdout.splitlines()
    ns_routes = run(["ip", "netns", "exec", "wan_alt", "ip", "-4", "route", "show", "default"]).stdout.splitlines()
    gw_by_dev = {}
    for rl in ns_routes:
        parts = rl.split()
        gw = parts[parts.index("via")+1] if "via" in parts else ""
        dv = parts[parts.index("dev")+1] if "dev" in parts else ""
        if dv:
            gw_by_dev[dv] = gw
    for line in br:
        parts = line.split()
        if not parts:
            continue
        nm = parts[0].split("@", 1)[0]
        if nm in ("lo", "veth-wan-ns"):
            continue
        st = parts[1] if len(parts) > 1 else ""
        ips = [x for x in parts[2:] if "." in x]
        ip_s = ips[0] if ips else ""
        if nm == primary_if:
            port_in_ns = True
            label = "Порт WAN (DHCP)"
        elif ip_s.startswith("172.20.10."):
            label = "iPhone USB"
        elif ip_s.startswith("192.168.42."):
            label = "Android USB"
        else:
            drv = run(["ip", "netns", "exec", "wan_alt", "ethtool", "-i", nm]).stdout
            if "driver: ipheth" in drv:
                label = "iPhone USB"
            elif "driver: rndis_host" in drv:
                label = "Android USB"
            else:
                label = "USB / Ethernet"
        ifaces.append({
            "iface": nm,
            "label": label,
            "state": st,
            "ip": ip_s,
            "gateway": gw_by_dev.get(nm, ""),
            "kind": "primary_port" if nm == primary_if else "usb_uplink",
        })

print(json.dumps({
    "ok": True,
    "ns_up": ns_up,
    "port_mode": "dhcp_field" if port_in_ns else "pppoe",
    "route_mode": route_mode,
    "ppp_default": ppp_def,
    "alt_default": alt_def,
    "alt_metric": alt_metric,
    "active_uplink": active_uplink,
    "ifaces": ifaces,
}, ensure_ascii=False))
PY
}

case "${1:-}" in
    ensure) ensure_ns; sync_host_route ;;
    attach-usb) attach_if "${2:-}" ;;
    detach-usb) detach_if "${2:-}" ;;
    port-dhcp) port_dhcp ;;
    port-pppoe) port_pppoe ;;
    route-mode) set_route_mode "${2:-auto}" ;;
    sync) sync_host_route ;;
    status) status_json ;;
    *) echo "Usage: $0 {ensure|attach-usb <if>|detach-usb <if>|port-dhcp|port-pppoe|route-mode <auto|primary|off>|sync|status}" >&2; exit 2 ;;
esac
