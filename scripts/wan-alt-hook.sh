#!/bin/bash
set -u
ACTION="${reason:-}"
MODE_FILE="/run/wan-alt-mode"
MODE="auto"
[ -f "$MODE_FILE" ] && MODE="$(cat "$MODE_FILE" 2>/dev/null || echo auto)"

has_any_alt_default() {
    ip -4 route show default | grep -q "default "
}

case "$ACTION" in
    BOUND|RENEW|REBIND|REBOOT|STATIC)
        if [ "$MODE" = "off" ]; then
            nsenter -t 1 -n ip route del default via 10.254.254.2 dev veth-wan-host 2>/dev/null || true
        elif [ "$MODE" = "primary" ]; then
            nsenter -t 1 -n ip route replace default via 10.254.254.2 dev veth-wan-host metric 20 2>/dev/null || true
        else
            nsenter -t 1 -n ip route replace default via 10.254.254.2 dev veth-wan-host metric 300 2>/dev/null || true
        fi
        ;;
    EXPIRE|FAIL|NAK|RELEASE|STOP|NOCARRIER|DEPARTED|DOWN)
        if ! has_any_alt_default; then
            nsenter -t 1 -n ip route del default via 10.254.254.2 dev veth-wan-host 2>/dev/null || true
        fi
        ;;
esac
exit 0
