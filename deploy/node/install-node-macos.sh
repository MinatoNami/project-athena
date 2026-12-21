#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABEL="com.athena.node"
BIN_DST="/usr/local/bin/athena-node"
STATE_DIR="/Library/Application Support/athena-node"
LOG_FILE="/Library/Logs/athena-node.log"
PLIST_DST="/Library/LaunchDaemons/${LABEL}.plist"
PLIST_SRC="$HERE/${LABEL}.plist"

CORE=""; TOKEN=""; BINARY=""; UNINSTALL=0

usage() {
    echo "usage: sudo install-node-macos.sh --core URL --token TOKEN --binary PATH" >&2
    echo "       sudo install-node-macos.sh --uninstall [--purge]" >&2
    echo "       (a token is not needed when this Mac is already enrolled)" >&2
    exit 2
}

PURGE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --core)      CORE="$2"; shift 2 ;;
        --token)     TOKEN="$2"; shift 2 ;;
        --binary)    BINARY="$2"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge)     PURGE=1; shift ;;
        -h|--help)   usage ;;
        *)           echo "unknown argument: $1" >&2; usage ;;
    esac
done

[[ "$(uname -s)" == "Darwin" ]] || { echo "this installer is for macOS; use install-node.sh on Linux" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "run with sudo: the agent runs as root so it can see every process and port" >&2; exit 1; }

if (( UNINSTALL )); then
    launchctl bootout "system/${LABEL}" 2>/dev/null || true
    rm -f "$PLIST_DST" "$BIN_DST"
    if (( PURGE )); then
        rm -rf "$STATE_DIR"
        echo "  removed the agent, its launch daemon and its identity"
    else
        echo "  removed the agent and its launch daemon; identity kept in $STATE_DIR (--purge removes it)"
    fi
    exit 0
fi

[[ -n "$BINARY" && -x "$BINARY" ]] || { echo "--binary must name a built athena-node for darwin" >&2; usage; }
grep -q "Mach-O" <<< "$(file "$BINARY")" || { echo "$BINARY is not a macOS binary" >&2; exit 1; }

install -d -m 0755 /usr/local/bin
install -m 0755 "$BINARY" "$BIN_DST"
install -d -m 0700 -o root -g wheel "$STATE_DIR"

if [[ -s "$STATE_DIR/node.json" ]]; then
    echo "  already enrolled; keeping the existing identity"
else
    [[ -n "$CORE" && -n "$TOKEN" ]] || { echo "not enrolled yet: --core and --token are required" >&2; usage; }
    echo "  enrolling with $CORE"
    ATHENA_NODE_STATE="$STATE_DIR" "$BIN_DST" enrol --core "$CORE" --token "$TOKEN"
fi

sed -e "s#@BIN@#${BIN_DST}#" -e "s#@STATE@#${STATE_DIR}#" -e "s#@LOG@#${LOG_FILE}#" \
    "$PLIST_SRC" > "$PLIST_DST"
chown root:wheel "$PLIST_DST"
chmod 0644 "$PLIST_DST"
plutil -lint "$PLIST_DST" >/dev/null

launchctl bootout "system/${LABEL}" 2>/dev/null || true
launchctl bootstrap system "$PLIST_DST"
launchctl enable "system/${LABEL}"

sleep 2
if grep -q "state = running" < <(launchctl print "system/${LABEL}" 2>/dev/null); then
    echo "  athena-node is running as a launch daemon; log: $LOG_FILE"
else
    echo "  athena-node did not start; last log lines:" >&2
    tail -n 20 "$LOG_FILE" >&2 || true
    exit 1
fi
