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
BUNDLE=""; RELEASE_TAG=""; SKIP_VERIFY_REASON=""; DOCKER_ENDPOINT=""

usage() {
    echo "usage: sudo install-node-macos.sh --core URL --token TOKEN --binary PATH [--bundle PATH]" >&2
    echo "                                  [--release-tag vX.Y.Z] [--skip-verify REASON]" >&2
    echo "                                  [--docker-host unix:///PATH|tcp://HOST:PORT]" >&2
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
        --docker-host) DOCKER_ENDPOINT="${2:-}"
            if [[ ! "$DOCKER_ENDPOINT" =~ ^(unix:///|tcp://)[A-Za-z0-9._:/@%+-]+$ ]]; then
                echo "--docker-host needs unix:///PATH or tcp://HOST:PORT" >&2; exit 2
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
    return 1
}

refuse_running() {
    echo "the running $LABEL daemon did not stop; its files were not changed or removed." >&2
    echo "  stop it with: sudo launchctl bootout system/$LABEL" >&2
    echo "  then run this again, or restart the Mac first if it still does not stop" >&2
    exit 1
}

# The daemon's process ID, or nothing unless launchd says it is running now.
daemon_pid() {
    launchctl print "system/${LABEL}" 2>/dev/null \
        | awk '/^\tstate = /{state=$3} /^\tpid = /{pid=$3} END{if (state == "running") print pid}' || true
}

# KeepAlive restarts a daemon that crashes, so being loaded, or running once, proves nothing: the
# same process must stay up for 15 seconds.
daemon_stays_up() {
    local pid=""
    for _ in {1..20}; do
        pid="$(daemon_pid)"
        [[ -z "$pid" ]] || break
        sleep 0.5
    done
    [[ -n "$pid" ]] || return 1
    for _ in {1..30}; do
        sleep 0.5
        [[ "$(daemon_pid)" == "$pid" ]] || return 1
    done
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
    stop_daemon || refuse_running
    rm -f "$PLIST_DST" "$BIN_DST" "$PROVENANCE_DST"
    rm -rf "$ROOT_DIR"/previous-install.*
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

# Prints why someone other than root could change what is in this directory, or nothing.
dir_problem() {
    if [[ -L "$1" ]]; then echo "is a symbolic link"
    elif [[ ! -d "$1" ]]; then echo "is not a directory"
    else release_not_root_only "$1"
    fi
}

require_root_only_dir() {
    local problem
    problem="$(dir_problem "$1")"
    [[ -z "$problem" ]] || refuse_path "$1" "$problem"
}

# The same rules for a directory and everything above it. Prints the first problem.
# One that does not exist passes if only root could create it.
path_problem() {
    local path="" part parts problem
    problem="$(dir_problem /)"
    [[ -z "$problem" ]] || { echo "/ $problem"; return; }
    IFS=/ read -r -a parts <<< "${1#/}"
    for part in "${parts[@]}"; do
        path="$path/$part"
        [[ -e "$path" || -L "$path" ]] || return 0
        problem="$(dir_problem "$path")"
        [[ -z "$problem" ]] || { echo "$path $problem"; return; }
    done
}

# The same rules for an executable. Prints the first problem.
executable_problem() {
    local target="$1" problem
    [[ "$target" == /* ]] || { echo "'$target' is not an absolute path"; return; }
    [[ "${target##*/}" == athena-node ]] || { echo "$target is not an athena-node, so what it runs is unknown"; return; }
    problem="$(path_problem "$(dirname "$target")")"
    [[ -z "$problem" ]] || { echo "$problem"; return; }
    if [[ -L "$target" ]]; then problem="is a symbolic link"
    elif [[ ! -f "$target" || ! -x "$target" ]]; then problem="is not an executable file"
    else problem="$(release_not_root_only "$target")"
    fi
    [[ -z "$problem" ]] || echo "$target $problem"
}

plist_value() { /usr/libexec/PlistBuddy -c "Print :$2" "$1" 2>/dev/null; }

# Prints why the root daemon must not use this path for its files, or nothing.
file_path_problem() {
    if [[ "$1" != /* ]]; then echo "'$1' is not an absolute path"
    elif [[ -L "$1" ]]; then echo "$1 is a symbolic link"
    else path_problem "$(dirname "$1")"
    fi
}

# Prints why this PATH must not be searched by the root daemon, or nothing. A directory only root can
# change may still hold a link to a user's program, so only the directories macOS itself protects
# pass, written exactly so. Without a PATH, launchd gives a daemon these same four.
search_path_problem() {
    local rest="$1:" dir
    while [[ -n "$rest" ]]; do
        dir="${rest%%:*}"
        rest="${rest#*:}"
        case "$dir" in
            /usr/bin|/bin|/usr/sbin|/sbin) ;;
            "") echo "its PATH has an empty entry, which means the current directory"; return ;;
            *)  echo "its PATH has '$dir', which is not one of macOS's own tool directories"; return ;;
        esac
    done
}

# Prints why launchd must not be given this saved plist, or nothing. launchd runs Program, or the
# first of ProgramArguments without it; every one that is there must pass. So must everything else in
# the file that decides what the daemon loads, runs or writes as root.
plist_problem() {
    local plist="$1" key name value found=0 problem
    [[ -f "$plist" && ! -L "$plist" ]] || { echo "its launch daemon file is not a regular file"; return; }
    problem="$(release_not_root_only "$plist")"
    [[ -z "$problem" ]] || { echo "its launch daemon file $problem"; return; }
    for key in Program ProgramArguments:0; do
        value="$(plist_value "$plist" "$key")" || continue
        found=1
        problem="$(executable_problem "$value")"
        [[ -z "$problem" ]] || { echo "$problem"; return; }
    done
    (( found )) || { echo "its launch daemon file does not say what it runs"; return; }
    # These make launchd run something other than the path checked above.
    for key in RootDirectory EnableGlobbing BundleProgram; do
        if plist_value "$plist" "$key" >/dev/null; then
            echo "its launch daemon file sets $key, which changes what it runs"; return
        fi
    done
    # The installer only ever passed "run"; --state would move the identity.
    if value="$(plist_value "$plist" ProgramArguments:2)"; then
        echo "its launch daemon file passes the agent an extra argument, '$value'"; return
    fi
    # The tools the agent runs inherit its environment, and DYLD_* loads code into the agent itself,
    # so only the variables the installer sets are accepted. DOCKER_HOST only says what is read.
    while IFS= read -r name; do
        case "$name" in
            ""|PATH|ATHENA_NODE_STATE|DOCKER_HOST) ;;
            *) echo "its launch daemon file sets $name, which the installer never did"; return ;;
        esac
    done <<< "$(plist_value "$plist" EnvironmentVariables | sed -n 's/^    \(.*\) = .*$/\1/p')"
    if value="$(plist_value "$plist" EnvironmentVariables:PATH)"; then
        problem="$(search_path_problem "$value")"
        [[ -z "$problem" ]] || { echo "$problem"; return; }
    fi
    if value="$(plist_value "$plist" EnvironmentVariables:ATHENA_NODE_STATE)"; then
        problem="$(file_path_problem "$value/node.json")"
        [[ -z "$problem" ]] || { echo "$problem (the earlier daemon keeps its identity in $value)"; return; }
    fi
    for key in StandardInPath StandardOutPath StandardErrorPath; do
        value="$(plist_value "$plist" "$key")" || continue
        problem="$(file_path_problem "$value")"
        [[ -z "$problem" ]] || { echo "$problem (the earlier daemon's $key is $value)"; return; }
    done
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
    install -m "$mode" -o root -g wheel "$src" "$dst.new"
    mv -f "$dst.new" "$dst"
}

# Everything is staged and checked here first; an existing install is untouched until it passes.
# /tmp, not TMPDIR: under sudo TMPDIR can belong to the user, who could swap the staged copy.
STAGE="$(mktemp -d /tmp/athena-node.XXXXXXXX)"
INSTALLED=("$BIN_DST" "$PROVENANCE_DST" "$PLIST_DST")
BACKUP=""       # root-only copy of the files above, as they were before this run
HAD=" "         # which of them existed
WAS_LOADED=0
ROLL_BACK=0     # set from before the old daemon is stopped until the new one is confirmed
UNSAFE=""       # why the earlier daemon must not be started again

put_back() {
    local dst="$1" saved
    saved="$BACKUP/$(basename "$dst")"
    rm -f "$dst.new"
    if [[ "$HAD" == *" $dst "* ]]; then
        cp -pP "$saved" "$dst.new" && mv -f "$dst.new" "$dst"
    else
        rm -f "$dst"
    fi
}

# Returns nonzero, having said why, unless everything is as it was before this run.
roll_back() {
    local dst saved ok=1
    echo "the install did not finish; restoring what was there before" >&2
    if daemon_loaded && ! stop_daemon; then
        echo "  could not stop the new daemon" >&2
        ok=0
    fi
    for dst in "$BIN_DST" "$PROVENANCE_DST"; do
        put_back "$dst" || { echo "  could not restore $dst" >&2; ok=0; }
    done
    # Judged once the binary is back and before the plist is: launchd also starts whatever is in
    # /Library/LaunchDaemons when the Mac restarts, so an unsafe plist must not be there at all.
    saved="$BACKUP/$(basename "$PLIST_DST")"
    if [[ -e "$saved" || -L "$saved" ]]; then
        UNSAFE="$(plist_problem "$saved")"
    fi
    if [[ -n "$UNSAFE" ]]; then
        rm -f "$PLIST_DST" "$PLIST_DST.new" \
            || { echo "  could not remove $PLIST_DST: delete it before this Mac restarts" >&2; ok=0; }
    else
        put_back "$PLIST_DST" || { echo "  could not restore $PLIST_DST" >&2; ok=0; }
    fi
    if [[ -n "$UNSAFE" ]]; then
        echo "  the earlier daemon was NOT started again, and will not start when this Mac restarts:" >&2
        echo "  $UNSAFE" >&2
        echo "  someone other than root could control what it runs or writes as root" >&2
    elif (( ok && WAS_LOADED )); then
        if launchctl bootstrap system "$PLIST_DST" && daemon_stays_up; then
            echo "  the earlier daemon is running again" >&2
        else
            echo "  the earlier files are back, but the earlier daemon is not running" >&2
            ok=0
        fi
    elif (( ok )); then
        echo "  no daemon was running before, so none was started" >&2
    fi
    if [[ -s "$STATE_DIR/node.json" ]] && (( ! ENROLLED )); then
        echo "  this Mac is now enrolled and keeps its identity: run this again without --token" >&2
    fi
    [[ -z "$UNSAFE" ]] && (( ok ))
}

cleanup() {
    local code=$?
    # A second signal must not interrupt the restore.
    trap '' INT TERM HUP PIPE
    set +e
    rm -rf "$STAGE"
    if (( ROLL_BACK )) && ! roll_back; then
        if [[ -n "$UNSAFE" ]]; then
            echo "NOT RESTORED: this Mac has no working athena-node daemon." >&2
            echo "  to repair it, run this installer again with a signed athena-node; it is installed" >&2
            echo "  in $BIN_DIR, where only root can write, and the earlier copy is not used" >&2
            [[ ! -s "$STATE_DIR/node.json" ]] \
                || echo "  this Mac stays enrolled, so no --token is needed" >&2
            echo "  the earlier launch daemon file is kept in $BACKUP for reference: do not put it back" >&2
            echo "  log: $LOG_FILE" >&2
        else
            echo "RESTORE FAILED: this Mac may have no working athena-node daemon." >&2
            echo "  the earlier files are kept in $BACKUP; log: $LOG_FILE" >&2
            echo "  once they are back in place: sudo launchctl bootstrap system $PLIST_DST" >&2
        fi
    elif [[ -n "$BACKUP" ]]; then
        rm -rf "$BACKUP"
        rmdir "$BIN_DIR" "$ROOT_DIR" "$STATE_DIR" 2>/dev/null
    fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 141' PIPE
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
DOCKER_ENTRY="${DOCKER_ENDPOINT:+<key>DOCKER_HOST</key><string>$DOCKER_ENDPOINT</string>}"
sed -e "s#@BIN@#${BIN_DST}#" -e "s#@STATE@#${STATE_DIR}#" -e "s#@LOG@#${LOG_FILE}#" \
    -e "s#<key>PATH</key>#${DOCKER_ENTRY}&#" \
    "$PLIST_SRC" > "$STAGE/daemon.plist"
plutil -lint "$STAGE/daemon.plist" >/dev/null

require_root_only_path "$(dirname "$PLIST_DST")"
require_root_only_path "$BIN_DIR" create

for dst in "${INSTALLED[@]}"; do
    [[ ! -d "$dst" ]] || { echo "$dst is a directory; remove it and run this again" >&2; exit 1; }
done

# From here until the new daemon is confirmed, any exit puts the earlier files back together.
BACKUP="$(mktemp -d "$ROOT_DIR/previous-install.XXXXXXXX")"
for dst in "${INSTALLED[@]}"; do
    if [[ -e "$dst" || -L "$dst" ]]; then
        cp -pP "$dst" "$BACKUP/"
        HAD="$HAD$dst "
    fi
done
if daemon_loaded; then WAS_LOADED=1; fi
ROLL_BACK=1
if ! stop_daemon; then
    ROLL_BACK=0
    refuse_running
fi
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
launchctl bootstrap system "$PLIST_DST"
launchctl enable "system/${LABEL}"
echo "  started; checking that it stays up"
if ! daemon_stays_up; then
    echo "  athena-node did not stay running; last log lines:" >&2
    tail -n 20 "$LOG_FILE" >&2 || true
    exit 1
fi
ROLL_BACK=0
echo "  athena-node is running as a launch daemon; log: $LOG_FILE"
# Only now: until here, going back to an earlier layout needed this binary.
remove_legacy_binary
