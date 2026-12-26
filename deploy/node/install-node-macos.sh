#!/usr/bin/env bash
set -euo pipefail

# System tools first: this runs as root, and Homebrew's directories may belong to a user.
# /Library/Athena/tools is where the README installs cosign.
PATH="/usr/bin:/bin:/usr/sbin:/sbin:/Library/Athena/tools:$PATH"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABEL="com.athena.node"
ROOT_DIR="/Library/Athena"
BIN_DIR="$ROOT_DIR/bin"
BIN_DST="$BIN_DIR/athena-node"
PROVENANCE_DST="$ROOT_DIR/binary-provenance"
LEGACY_BIN="/usr/local/bin/athena-node"
STATE_DIR="/Library/Application Support/athena-node"
LOG_FILE="/Library/Logs/athena-node.log"
PLIST_DST="/Library/LaunchDaemons/${LABEL}.plist"
PLIST_SRC="$HERE/${LABEL}.plist"
IDENTITY_FILE="$HERE/../release-identity.env"
VERIFY_LIB="$HERE/../scripts/release-verify.sh"

CORE=""; TOKEN=""; BINARY=""; UNINSTALL=0
BUNDLE=""; RELEASE_TAG=""; SKIP_VERIFY_REASON=""

usage() {
    echo "usage: sudo install-node-macos.sh --core URL --token TOKEN --binary PATH [--bundle PATH]" >&2
    echo "                                  [--release-tag vX.Y.Z] [--skip-verify REASON]" >&2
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
        --bundle)    BUNDLE="$2"; shift 2 ;;
        --release-tag) RELEASE_TAG="$2"; shift 2 ;;
        --identity-file) IDENTITY_FILE="$2"; shift 2 ;;
        --skip-verify)
            SKIP_VERIFY_REASON="${2:-}"
            if [[ -z "$SKIP_VERIFY_REASON" || "$SKIP_VERIFY_REASON" == -* ]]; then
                echo "--skip-verify needs a reason, e.g. --skip-verify 'local build'" >&2; exit 2
            fi
            shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge)     PURGE=1; shift ;;
        -h|--help)   usage ;;
        *)           echo "unknown argument: $1" >&2; usage ;;
    esac
done

[[ "$(uname -s)" == "Darwin" ]] || { echo "this installer is for macOS; use install-node.sh on Linux" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "run with sudo: the agent runs as root so it can see every process and port" >&2; exit 1; }

daemon_loaded() { launchctl print "system/${LABEL}" >/dev/null 2>&1; }

# launchd kills a daemon that ignores the request after 20 seconds, so wait longer than that.
stop_daemon() {
    launchctl bootout "system/${LABEL}" 2>/dev/null || true
    for _ in {1..60}; do
        daemon_loaded || return 0
        sleep 0.5
    done
    echo "the running $LABEL daemon did not stop; its files were not changed or removed." >&2
    echo "  stop it with: sudo launchctl bootout system/$LABEL" >&2
    echo "  then run this again, or restart the Mac first if it still does not stop" >&2
    return 1
}

# Earlier installs put the agent here, where a Homebrew user may be able to replace it.
# It is only ever deleted: never run, copied or trusted.
remove_legacy_binary() {
    [[ -e "$LEGACY_BIN" || -L "$LEGACY_BIN" ]] || return 0
    if rm -f "$LEGACY_BIN"; then
        echo "  removed the earlier agent at $LEGACY_BIN"
    else
        echo "  could not remove $LEGACY_BIN; nothing runs it any more, so delete it by hand" >&2
    fi
}

if (( UNINSTALL )); then
    stop_daemon || exit 1
    rm -f "$PLIST_DST" "$BIN_DST" "$PROVENANCE_DST"
    remove_legacy_binary
    rmdir "$BIN_DIR" "$ROOT_DIR" 2>/dev/null || true
    if (( PURGE )); then
        rm -rf "$STATE_DIR"
        echo "  removed the agent, its launch daemon and its identity"
    else
        echo "  removed the agent and its launch daemon; identity kept in $STATE_DIR (--purge removes it)"
    fi
    exit 0
fi

[[ -n "$BINARY" && -f "$BINARY" ]] || { echo "--binary must name an athena-node for darwin" >&2; usage; }
BUNDLE="${BUNDLE:-$BINARY.sigstore.json}"
ENROLLED=0
[[ -s "$STATE_DIR/node.json" ]] && ENROLLED=1
(( ENROLLED )) || [[ -n "$CORE" && -n "$TOKEN" ]] \
    || { echo "not enrolled yet: --core and --token are required" >&2; usage; }

[[ -r "$VERIFY_LIB" ]] || {
    echo "release verification library not found at $VERIFY_LIB; run this script from an Athena checkout's deploy/node" >&2
    exit 1
}
# shellcheck source=/dev/null
. "$VERIFY_LIB"

refuse_path() {
    echo "refusing to install: $1 $2, so someone other than root could replace what the root daemon runs" >&2
    exit 1
}

require_root_only_dir() {
    local dir="$1" problem
    [[ ! -L "$dir" ]] || refuse_path "$dir" "is a symbolic link"
    [[ -d "$dir" ]] || refuse_path "$dir" "is not a directory"
    problem="$(release_not_root_only "$dir")"
    [[ -z "$problem" ]] || refuse_path "$dir" "$problem"
}

# Checks every directory from / down. With "create", missing ones are made root:wheel 0755.
require_root_only_path() {
    local target="$1" create="${2:-}" path="" part parts
    require_root_only_dir /
    IFS=/ read -r -a parts <<< "${target#/}"
    for part in "${parts[@]}"; do
        path="$path/$part"
        if [[ -n "$create" && ! -e "$path" && ! -L "$path" ]]; then
            mkdir -m 0755 "$path"
            chown root:wheel "$path"
        fi
        require_root_only_dir "$path"
    done
}

# Replaces a file by rename, so there is never a half-written one and a link is never followed.
place() {
    local mode="$1" src="$2" dst="$3"
    [[ ! -d "$dst" ]] || { echo "$dst is a directory; remove it and run this again" >&2; exit 1; }
    install -m "$mode" -o root -g wheel "$src" "$dst.new"
    mv -f "$dst.new" "$dst"
}

# Everything is staged and checked here first; an existing install is untouched until it passes.
# /tmp, not TMPDIR: under sudo TMPDIR can belong to the user, who could swap the staged copy.
STAGE="$(mktemp -d /tmp/athena-node.XXXXXXXX)"
RESTART_OLD=0
cleanup() {
    rm -rf "$STAGE"
    (( RESTART_OLD )) || return 0
    echo "  the install did not finish; starting the daemon again from $PLIST_DST" >&2
    launchctl bootstrap system "$PLIST_DST" || true
}
trap cleanup EXIT
STAGED_BIN="$STAGE/athena-node"
# cat, not cp: a browser's quarantine attribute must not follow the binary into the daemon.
cat "$BINARY" > "$STAGED_BIN"
grep -q "Mach-O" <<< "$(file "$STAGED_BIN")" || { echo "$BINARY is not a macOS binary" >&2; exit 1; }
BIN_SHA256="$( (shasum -a 256 "$STAGED_BIN" 2>/dev/null || sha256sum "$STAGED_BIN") | cut -d' ' -f1)"
if [[ -n "$SKIP_VERIFY_REASON" ]]; then
    release_identity_load "$IDENTITY_FILE" 2>/dev/null || true
    release_log_skip "athena-node binary $BINARY (sha256 $BIN_SHA256)" "$SKIP_VERIFY_REASON"
    PROVENANCE="UNVERIFIED sha256 $BIN_SHA256 skipped by ${SUDO_USER:-${USER:-unknown}} at $(date -u +%Y-%m-%dT%H:%M:%SZ): $SKIP_VERIFY_REASON"
else
    release_identity_load "$IDENTITY_FILE" \
        || { echo "refusing to install an unverified agent; pass --skip-verify REASON only for a build you made yourself" >&2; exit 1; }
    if ! release_verify_blob "$STAGED_BIN" "$BUNDLE" "$RELEASE_TAG"; then
        echo "refusing to install $BINARY: it is not a signed Athena release binary; nothing was changed." >&2
        echo "  expected signer: $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW on a v* tag" >&2
        echo "  pass --skip-verify REASON only for a build you made yourself; the skip is logged" >&2
        exit 1
    fi
    echo "  verified $BINARY: signed by $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW (sha256 $BIN_SHA256)"
    PROVENANCE="VERIFIED sha256 $BIN_SHA256 signer $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW${RELEASE_TAG:+@refs/tags/$RELEASE_TAG} at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi
printf '%s\n' "$PROVENANCE" > "$STAGE/provenance"
sed -e "s#@BIN@#${BIN_DST}#" -e "s#@STATE@#${STATE_DIR}#" -e "s#@LOG@#${LOG_FILE}#" \
    "$PLIST_SRC" > "$STAGE/daemon.plist"
plutil -lint "$STAGE/daemon.plist" >/dev/null

require_root_only_path "$(dirname "$PLIST_DST")"
require_root_only_path "$BIN_DIR" create

# Nothing is replaced until the old daemon is gone. If a later step fails, it is started again.
WAS_LOADED=0
if daemon_loaded; then WAS_LOADED=1; fi
stop_daemon || exit 1
if (( WAS_LOADED )) && [[ -f "$PLIST_DST" ]]; then RESTART_OLD=1; fi
place 0755 "$STAGED_BIN" "$BIN_DST"
place 0644 "$STAGE/provenance" "$PROVENANCE_DST"
install -d -m 0700 -o root -g wheel "$STATE_DIR"

if (( ENROLLED )); then
    echo "  already enrolled; keeping the existing identity"
else
    echo "  enrolling with $CORE"
    ATHENA_NODE_STATE="$STATE_DIR" "$BIN_DST" enrol --core "$CORE" --token "$TOKEN"
fi

place 0644 "$STAGE/daemon.plist" "$PLIST_DST"
RESTART_OLD=0
launchctl bootstrap system "$PLIST_DST"
remove_legacy_binary
launchctl enable "system/${LABEL}"

sleep 2
if grep -q "state = running" < <(launchctl print "system/${LABEL}" 2>/dev/null); then
    echo "  athena-node is running as a launch daemon; log: $LOG_FILE"
else
    echo "  athena-node did not start; last log lines:" >&2
    tail -n 20 "$LOG_FILE" >&2 || true
    exit 1
fi
