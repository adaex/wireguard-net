#!/bin/bash
# install-relay.sh：在 Linux 中转机一键编译并部署单端口 wireguard-net-relay 盲中继服务
# 用法：
#   ./relay/install-relay.sh install [--port 13345]
#   ./relay/install-relay.sh uninstall
set -euo pipefail
export LC_ALL=C

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN_PATH=/usr/local/libexec/wireguard-net-relay
UNIT_PATH=/etc/systemd/system/wireguard-net-relay.service

usage() {
    cat <<'EOF' >&2
用法：
  install-relay.sh install [--port 13345]
  install-relay.sh uninstall
EOF
    exit 2
}

is_valid_port() {
    [[ ${1:-} =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}

TMP_BIN=""
TMP_UNIT=""

cleanup_tmp() {
    trap '' INT TERM
    if [ -n "${TMP_BIN:-}" ]; then rm -f "$TMP_BIN" || true; fi
    if [ -n "${TMP_UNIT:-}" ]; then rm -f "$TMP_UNIT" || true; fi
}

cmd_install() {
    local port=13345
    while [ $# -gt 0 ]; do
        case "$1" in
            --port) [ $# -ge 2 ] || usage; port=$2; shift 2 ;;
            *)      usage ;;
        esac
    done
    is_valid_port "$port" || { echo "错误：非法端口 '$port'（User=nobody 仅支持 1024-65535）" >&2; exit 2; }

    local cc_bin=""
    cc_bin=$(command -v gcc || command -v cc || true)
    if [ -z "$cc_bin" ]; then
        echo "错误：未找到 gcc/cc 编译器" >&2
        exit 1
    fi

    install -d -m 755 /usr/local/libexec
    TMP_BIN="${BIN_PATH}.tmp.$$"
    TMP_UNIT="${UNIT_PATH}.tmp.$$"
    trap cleanup_tmp EXIT
    trap 'exit 130' INT TERM

    "$cc_bin" -O2 -Wall -Wextra -Werror -std=c99 -o "$TMP_BIN" "$SCRIPT_DIR/wireguard-net-relay.c"
    chmod 755 "$TMP_BIN"
    chown root:root "$TMP_BIN"
    mv -f "$TMP_BIN" "$BIN_PATH"
    TMP_BIN=""

    sed "s/__PORT__/${port}/g" "$SCRIPT_DIR/wireguard-net-relay.service.tmpl" > "$TMP_UNIT"
    chmod 644 "$TMP_UNIT"
    chown root:root "$TMP_UNIT"
    mv -f "$TMP_UNIT" "$UNIT_PATH"
    TMP_UNIT=""
    trap - EXIT INT TERM

    systemctl daemon-reload
    systemctl enable wireguard-net-relay.service
    systemctl restart wireguard-net-relay.service
    echo "✓ wireguard-net-relay 已部署并运行（0.0.0.0:${port}/udp，User=nobody）"
}

cmd_uninstall() {
    [ $# -eq 0 ] || usage
    systemctl disable --now wireguard-net-relay.service >/dev/null 2>&1 || true
    rm -f "$UNIT_PATH" "$BIN_PATH"
    systemctl daemon-reload
    echo "✓ wireguard-net-relay 已停用并移除"
}

main() {
    if [ "$EUID" -ne 0 ]; then
        echo "错误：请以 root 运行本脚本" >&2
        exit 1
    fi
    [ $# -ge 1 ] || usage
    local cmd=$1
    shift
    case "$cmd" in
        install)   cmd_install "$@" ;;
        uninstall) cmd_uninstall "$@" ;;
        *)         usage ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
