#!/usr/bin/env bash
set -euo pipefail

HERE="$(dirname "${BASH_SOURCE[0]}")"
CORE=""; TOKEN=""; DOCKER_PROXY="tcp://127.0.0.1:2375"
BIN_SRC="$HERE/athena-node"
UNIT_SRC="$HERE/athena-node.service"
AUTH_JOURNAL_SRC="$HERE/athena-node.service.d/auth-journal.conf"
AUTH_JOURNAL_DST=/etc/systemd/system/athena-node.service.d/auth-journal.conf
AUTH_JOURNAL=""
USER_PATHS_TEMPLATE="$HERE/athena-node.service.d/user-paths.conf.template"
USER_PATHS_DST=/etc/systemd/system/athena-node.service.d/user-paths.conf
USER_PATHS_LIST=/etc/athena-node/user-paths
USER_PATHS=()
USER_PATHS_MODE=""
USER_PATH_PATTERN='^/(home/[A-Za-z0-9._-]+|root)(/[A-Za-z0-9._-]+)+\.(json|toml)$'
BUNDLE=""; RELEASE_TAG=""; SKIP_VERIFY_REASON=""
WITH_HELPER=0; HELPER_SRC="$HERE/athena-helper"; HELPER_UNIT_SRC="$HERE/athena-helper.service"
GRANT_KEY=""; HELPER_ACTIONS=""; HELPER_BUNDLE=""
IDENTITY_FILE="$HERE/../release-identity.env"
VERIFY_LIB="$HERE/../scripts/release-verify.sh"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --core)   CORE="$2"; shift 2 ;;
        --token)  TOKEN="$2"; shift 2 ;;
        --binary) BIN_SRC="$2"; shift 2 ;;
        --docker-proxy) DOCKER_PROXY="$2"; shift 2 ;;
        --no-docker) DOCKER_PROXY=""; shift ;;
        --auth-journal) AUTH_JOURNAL=on; shift ;;
        --no-auth-journal) AUTH_JOURNAL=off; shift ;;
        --user-path) USER_PATHS+=("${2:-}"); USER_PATHS_MODE="set"; shift 2 ;;
        --no-user-paths) USER_PATHS_MODE="clear"; shift ;;
        --bundle) BUNDLE="$2"; shift 2 ;;
        --release-tag) RELEASE_TAG="$2"; shift 2 ;;
        --identity-file) IDENTITY_FILE="$2"; shift 2 ;;
        --with-helper) WITH_HELPER=1; shift ;;
        --helper-binary) HELPER_SRC="$2"; shift 2 ;;
        --helper-bundle) HELPER_BUNDLE="$2"; shift 2 ;;
        --grant-public-key) GRANT_KEY="$2"; shift 2 ;;
        --helper-actions) HELPER_ACTIONS="$2"; shift 2 ;;
        --skip-verify)
            SKIP_VERIFY_REASON="${2:-}"
            if [[ -z "$SKIP_VERIFY_REASON" || "$SKIP_VERIFY_REASON" == -* ]]; then
                echo "--skip-verify needs a reason, e.g. --skip-verify 'air-gapped site'" >&2; exit 2
            fi
            shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

ALREADY_ENROLLED=0
[[ -s /var/lib/athena-node/node.json ]] && ALREADY_ENROLLED=1

if (( ! ALREADY_ENROLLED )) && [[ -z "$CORE" || -z "$TOKEN" ]]; then
    echo "usage: install-node.sh --core URL --token TOKEN [--binary PATH] [--bundle PATH]" >&2
    echo "                       [--release-tag vX.Y.Z] [--skip-verify REASON]" >&2
    echo "                       [--with-helper --grant-public-key FILE [--helper-binary PATH] [--helper-bundle PATH]" >&2
    echo "                        [--helper-actions host.firewall_block,host.service_stop,...]]" >&2
    echo "                       [--auth-journal | --no-auth-journal]" >&2
    echo "                       [--user-path /home/USER/FILE.json ... | --no-user-paths]" >&2
    echo "       (a token is not needed when this host is already enrolled)" >&2
    exit 2
fi
[[ -f "$BIN_SRC" ]] || { echo "agent binary not found at $BIN_SRC" >&2; exit 1; }
[[ -f "$UNIT_SRC" ]] || { echo "agent unit not found at $UNIT_SRC" >&2; exit 1; }
if (( WITH_HELPER )); then
    [[ -f "$HELPER_SRC" ]] || { echo "helper binary not found at $HELPER_SRC" >&2; exit 1; }
    [[ -f "$HELPER_UNIT_SRC" ]] || { echo "helper unit not found at $HELPER_UNIT_SRC" >&2; exit 1; }
    [[ -s "$GRANT_KEY" ]] || {
        echo "--with-helper needs --grant-public-key FILE: the signer's grant public key, never the node-task key" >&2
        exit 2
    }
    ACTIONS_JSON=""
    if [[ -n "$HELPER_ACTIONS" ]]; then
        IFS=',' read -r -a CHOSEN <<< "$HELPER_ACTIONS"
        for action in "${CHOSEN[@]}"; do
            [[ "$action" =~ ^[a-z][a-z0-9_.]{0,63}$ ]] || { echo "bad helper action: $action" >&2; exit 2; }
            ACTIONS_JSON="${ACTIONS_JSON:+$ACTIONS_JSON,}\"$action\""
        done
    fi
fi
if [[ "$AUTH_JOURNAL" == on ]]; then
    [[ -f "$AUTH_JOURNAL_SRC" ]] || { echo "journal drop-in not found at $AUTH_JOURNAL_SRC" >&2; exit 1; }
fi

valid_user_path() {
    local path="$1"
    [[ ${#path} -le 512 && "$path" =~ $USER_PATH_PATTERN ]] || return 1
    case "$path/" in
        */./*|*/../*|*//*) return 1 ;;
    esac
    return 0
}

WANTED_USER_PATHS=""
if [[ "$USER_PATHS_MODE" == set ]]; then
    for path in "${USER_PATHS[@]}"; do
        valid_user_path "$path" || {
            echo "refusing per-user path '$path': list canonical .json or .toml files under /home/USER or /root" >&2
            exit 2
        }
    done
    mapfile -t SORTED_USER_PATHS < <(printf '%s\n' "${USER_PATHS[@]}" | LC_ALL=C sort -u)
    WANTED_USER_PATHS="$(printf '%s\n' "${SORTED_USER_PATHS[@]}")"
    (( ${#SORTED_USER_PATHS[@]} <= 64 )) \
        || { echo "at most 64 per-user paths may be opted in" >&2; exit 2; }
    [[ -f "$USER_PATHS_TEMPLATE" ]] || { echo "per-user drop-in template not found at $USER_PATHS_TEMPLATE" >&2; exit 1; }
    CURRENT_USER_PATHS="$(cat "$USER_PATHS_LIST" 2>/dev/null || true)"
    if (( ALREADY_ENROLLED )) && [[ -z "$TOKEN" && "$WANTED_USER_PATHS" != "$CURRENT_USER_PATHS" ]]; then
        echo "changing the per-user paths widens what the agent reads, so core must record it:" >&2
        echo "  re-run with --core URL --token TOKEN (a fresh enrolment token) to re-enrol" >&2
        exit 2
    fi
fi
BUNDLE="${BUNDLE:-$BIN_SRC.sigstore.json}"

[[ -r "$VERIFY_LIB" ]] || {
    echo "release verification library not found at $VERIFY_LIB; run this script from an Athena checkout's deploy/node" >&2
    exit 1
}
# shellcheck source=/dev/null
. "$VERIFY_LIB"

# Everything is staged and checked here first; nothing on the host changes until
# every input has passed.
STAGE="$(mktemp -d)"
STATE_DIR=/var/lib/athena-node
CONFIG_DIR=/etc/athena-node
DROPIN_DIR=/etc/systemd/system/athena-node.service.d
UNITS=(athena-node)
# Every file this run may replace. Add a file here before placing it anywhere below.
INSTALLED=(
    /usr/local/bin/athena-node
    /etc/systemd/system/athena-node.service
    "$CONFIG_DIR/binary-provenance"
    "$DROPIN_DIR/docker.conf"
    "$AUTH_JOURNAL_DST"
    "$USER_PATHS_DST"
    "$USER_PATHS_LIST"
)
if (( WITH_HELPER )); then
    UNITS+=(athena-helper)
    INSTALLED+=(
        /usr/local/bin/athena-helper
        /etc/systemd/system/athena-helper.service
        /etc/athena-helper/grant.pub
        /etc/athena-helper/helper.json
        "$DROPIN_DIR/helper.conf"
    )
fi
BACKUP=""        # root-only copy of the files above, as they were before this run
HAD=" "          # which of them existed
NEW_DIRS=""      # directories this run created, innermost first
WAS_RUNNING=()   # units that were active
WAS_RETRYING=()  # units that systemd was still trying to start
WAS_ENABLED=" "  # units that start at boot
ENABLING=0       # set once this run may have enabled a unit
ENROLLED_NOW=0
ROLL_BACK=0      # set from before the first file is replaced until the new services are confirmed

active_state() { systemctl show -p ActiveState "$1.service" 2>/dev/null | sed -n 's/^ActiveState=//p'; }

# "unit=PID" for each unit, or nonzero unless systemd says that all of them are running now.
running_pids() {
    local unit pid
    for unit in "$@"; do
        pid="$(systemctl show -p ActiveState -p MainPID "$unit.service" 2>/dev/null \
            | awk -F= '/^ActiveState=/{state=$2} /^MainPID=/{pid=$2} END{if (state == "active" && pid > 0) print pid}')"
        [[ -n "$pid" ]] || return 1
        echo "$unit=$pid"
    done
}

# Restart=always restarts a service that crashes, so being active once proves nothing: the same
# processes must stay up for 15 seconds.
stay_up() {
    local pids=""
    for _ in {1..20}; do
        if pids="$(running_pids "$@")"; then break; fi
        pids=""
        sleep 0.5
    done
    [[ -n "$pids" ]] || return 1
    for _ in {1..30}; do
        sleep 0.5
        [[ "$(running_pids "$@")" == "$pids" ]] || return 1
    done
}

make_dir() {
    [[ -d "$1" ]] || NEW_DIRS="$1 $NEW_DIRS"
    install -d "${@:2}" "$1"
}

# Replaces a file by rename, so there is never a half-written one and a link is never followed.
place() {
    local mode="$1" src="$2" dst="$3"
    install -m "$mode" -o root -g root "$src" "$dst.new"
    mv -fT "$dst.new" "$dst"
}

put_back() {
    local dst="$1" saved
    saved="$BACKUP/$(basename "$dst")"
    rm -f "$dst.new"
    if [[ "$HAD" == *" $dst "* ]]; then
        cp -pP "$saved" "$dst.new" && mv -fT "$dst.new" "$dst"
    else
        rm -f "$dst"
    fi
}

# Returns nonzero, having said why, unless everything is as it was before this run.
roll_back() {
    local unit dst ok=1
    echo "the install did not finish; restoring what was there before" >&2
    for unit in "${UNITS[@]}"; do
        systemctl stop "$unit.service" 2>/dev/null
        case "$(active_state "$unit")" in
            inactive|failed) ;;
            *) echo "  could not stop $unit" >&2; ok=0 ;;
        esac
        # While the unit file is still there: systemd needs it to find what to undo.
        if (( ENABLING )) && [[ "$WAS_ENABLED" != *" $unit "* ]]; then
            systemctl disable "$unit.service" >/dev/null 2>&1 \
                || { echo "  could not disable $unit" >&2; ok=0; }
        fi
    done
    for dst in "${INSTALLED[@]}"; do
        put_back "$dst" || { echo "  could not restore $dst" >&2; ok=0; }
    done
    systemctl daemon-reload || { echo "  systemd could not reload its units" >&2; ok=0; }
    for unit in "${UNITS[@]}"; do
        systemctl reset-failed "$unit.service" 2>/dev/null
    done
    if (( ok && ${#WAS_RETRYING[@]} )); then
        systemctl start "${WAS_RETRYING[@]}" 2>/dev/null
        echo "  started again, but not staying up before this run either: ${WAS_RETRYING[*]}" >&2
    fi
    if (( ok && ${#WAS_RUNNING[@]} )); then
        if systemctl start "${WAS_RUNNING[@]}" && stay_up "${WAS_RUNNING[@]}"; then
            echo "  running again as before: ${WAS_RUNNING[*]}" >&2
        else
            echo "  the earlier files are back, but not everything is running that was: ${WAS_RUNNING[*]}" >&2
            ok=0
        fi
    elif (( ok && ! ${#WAS_RETRYING[@]} )); then
        echo "  no service was running before, so none was started" >&2
    fi
    if [[ -s "$STATE_DIR/node.json" ]] && (( ENROLLED_NOW || ! ALREADY_ENROLLED )); then
        if [[ "$USER_PATHS_MODE" == set && "$WANTED_USER_PATHS" != "$CURRENT_USER_PATHS" ]]; then
            echo "  this host is now enrolled and keeps its identity, but the per-user paths were not kept:" >&2
            echo "  run this again with a fresh --token to opt in to them, or without --user-path and --token" >&2
        else
            echo "  this host is now enrolled and keeps its identity: run this again without --token" >&2
        fi
    fi
    (( ok ))
}

cleanup() {
    local code=$? dir
    # A second signal must not interrupt the restore.
    trap '' INT TERM HUP PIPE
    set +e
    rm -rf "$STAGE"
    if (( ROLL_BACK )) && ! roll_back; then
        echo "RESTORE FAILED: this host may have no working ${UNITS[*]}." >&2
        echo "  the earlier files are kept in $BACKUP; its original-paths lists where each belongs" >&2
        echo "  once they are back in place: systemctl daemon-reload && systemctl restart ${UNITS[*]}" >&2
    else
        [[ -z "$BACKUP" ]] || rm -rf "$BACKUP"
        for dir in $NEW_DIRS; do rmdir "$dir" 2>/dev/null; done
    fi
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 141' PIPE
STAGED_BIN="$STAGE/athena-node"
STAGED_HELPER="$STAGE/athena-helper"
STAGED_GRANT_KEY="$STAGE/grant.pub"
STAGED_CONFIG="$STAGE/helper.json"
cp "$BIN_SRC" "$STAGED_BIN"
BIN_SHA256="$( (sha256sum "$STAGED_BIN" 2>/dev/null || shasum -a 256 "$STAGED_BIN") | cut -d' ' -f1)"
if [[ -n "$SKIP_VERIFY_REASON" ]]; then
    release_identity_load "$IDENTITY_FILE" 2>/dev/null || true
    release_log_skip "athena-node binary $BIN_SRC (sha256 $BIN_SHA256)" "$SKIP_VERIFY_REASON"
    PROVENANCE="UNVERIFIED sha256 $BIN_SHA256 skipped by ${SUDO_USER:-${USER:-unknown}} at $(date -u +%Y-%m-%dT%H:%M:%SZ): $SKIP_VERIFY_REASON"
else
    release_identity_load "$IDENTITY_FILE" \
        || { echo "refusing to install an unverified agent; pass --skip-verify REASON only for air-gapped installs" >&2; exit 1; }
    if ! release_verify_blob "$STAGED_BIN" "$BUNDLE" "$RELEASE_TAG"; then
        echo "refusing to install $BIN_SRC: it is not a signed Athena release binary." >&2
        echo "  expected signer: $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW on a v* tag" >&2
        echo "  pass --skip-verify REASON only for air-gapped installs; the skip is logged" >&2
        exit 1
    fi
    echo "  verified $BIN_SRC: signed by $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW (sha256 $BIN_SHA256)"
    PROVENANCE="VERIFIED sha256 $BIN_SHA256 signer $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW${RELEASE_TAG:+@refs/tags/$RELEASE_TAG} at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi

helper_validate() {
    "$STAGED_HELPER" validate --config "$STAGED_CONFIG" --grant-public-key "$STAGED_GRANT_KEY" \
        --node-state /var/lib/athena-node/node.json
}

if (( WITH_HELPER )); then
    cp "$HELPER_SRC" "$STAGED_HELPER"
    HELPER_SHA256="$( (sha256sum "$STAGED_HELPER" 2>/dev/null || shasum -a 256 "$STAGED_HELPER") | cut -d' ' -f1)"
    if [[ -n "$SKIP_VERIFY_REASON" ]]; then
        release_log_skip "athena-helper binary $HELPER_SRC (sha256 $HELPER_SHA256)" "$SKIP_VERIFY_REASON"
    elif ! release_verify_blob "$STAGED_HELPER" "${HELPER_BUNDLE:-$HELPER_SRC.sigstore.json}" "$RELEASE_TAG"; then
        echo "refusing to install $HELPER_SRC: it is not a signed Athena release binary; nothing was changed." >&2
        exit 1
    else
        echo "  verified $HELPER_SRC: signed by $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW (sha256 $HELPER_SHA256)"
    fi
    chmod 0700 "$STAGED_HELPER"
    cp "$GRANT_KEY" "$STAGED_GRANT_KEY"
    printf '{%s}\n' "${ACTIONS_JSON:+\"actions\":[$ACTIONS_JSON]}" > "$STAGED_CONFIG"
    helper_validate || {
        echo "the helper refused its grant key or configuration; nothing was changed" >&2
        echo "  (if it could not be executed, point TMPDIR at a directory that is not mounted noexec)" >&2
        exit 1
    }
fi

[[ $EUID -eq 0 ]] || { echo "run as root: the agent needs a service account and a unit file" >&2; exit 1; }

for dst in "${INSTALLED[@]}"; do
    if [[ -d "$dst" ]]; then
        echo "$dst is a directory; remove it and run this again" >&2
        exit 1
    fi
done
for unit in "${UNITS[@]}"; do
    case "$(active_state "$unit")" in
        active|reloading) WAS_RUNNING+=("$unit") ;;
        activating) WAS_RETRYING+=("$unit") ;;
        "") echo "systemd did not say whether $unit is running; nothing was changed" >&2; exit 1 ;;
    esac
    if [[ "$(systemctl is-enabled "$unit.service" 2>/dev/null)" == enabled ]]; then
        WAS_ENABLED="$WAS_ENABLED$unit "
    fi
done

if ! id athena-node >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin athena-node
    echo "  created service account athena-node"
fi

# The agent owns its state directory, so root must not write there: a planted symlink would be
# followed. The provenance record and the backup live where the agent cannot write or replace them.
make_dir "$CONFIG_DIR" -m 0755 -o root -g root

# From here until the new services are confirmed, any exit puts the earlier files back together.
BACKUP="$(mktemp -d "$CONFIG_DIR/previous-install.XXXXXXXX")"
for dst in "${INSTALLED[@]}"; do
    if [[ -e "$dst" || -L "$dst" ]]; then
        cp -pP "$dst" "$BACKUP/"
        echo "$dst" >> "$BACKUP/original-paths"
        HAD="$HAD$dst "
    fi
done
ROLL_BACK=1

place 0755 "$STAGED_BIN" /usr/local/bin/athena-node
place 0644 "$UNIT_SRC" /etc/systemd/system/athena-node.service
printf '%s\n' "$PROVENANCE" > "$STAGE/provenance"
place 0644 "$STAGE/provenance" "$CONFIG_DIR/binary-provenance"
make_dir "$STATE_DIR" -m 0700 -o athena-node -g athena-node

case "$USER_PATHS_MODE" in
    set)
        printf '%s\n' "$WANTED_USER_PATHS" > "$STAGE/user-paths"
        place 0644 "$STAGE/user-paths" "$USER_PATHS_LIST"
        ;;
    clear)
        rm -f "$USER_PATHS_LIST"
        ;;
esac

if (( ALREADY_ENROLLED )) && [[ -z "$TOKEN" ]]; then
    echo "  already enrolled; keeping the existing identity"
else
    echo "  enrolling with $CORE"
    runuser -u athena-node -- env ATHENA_NODE_STATE=/var/lib/athena-node \
        /usr/local/bin/athena-node enrol --core "$CORE" --token "$TOKEN"
    ENROLLED_NOW=1
fi

make_dir "$DROPIN_DIR" -m 0755
if [[ -n "$DOCKER_PROXY" ]]; then
    printf '[Service]\nEnvironment=DOCKER_HOST=%s\n' "$DOCKER_PROXY" > "$STAGE/docker.conf"
    echo "  container inventory via $DOCKER_PROXY (read-only; no docker group)"
else
    printf '[Service]\nEnvironment=DOCKER_HOST=\n' > "$STAGE/docker.conf"
    echo "  container inventory disabled; the gap will be reported, not hidden"
fi
place 0644 "$STAGE/docker.conf" "$DROPIN_DIR/docker.conf"

if (( WITH_HELPER )); then
    # A first enrolment only now has the node-task key that the grant key must differ from.
    helper_validate \
        || { echo "the helper refused this node's identity; the helper was not installed" >&2; exit 1; }
    place 0755 "$STAGED_HELPER" /usr/local/bin/athena-helper
    place 0644 "$HELPER_UNIT_SRC" /etc/systemd/system/athena-helper.service
    make_dir /etc/athena-helper -m 0755
    place 0644 "$STAGED_GRANT_KEY" /etc/athena-helper/grant.pub
    place 0644 "$STAGED_CONFIG" /etc/athena-helper/helper.json
    /usr/local/bin/athena-helper check --config /etc/athena-helper/helper.json \
        || { echo "the helper refused its configuration; not enabling it" >&2; exit 1; }
    printf '[Service]\nEnvironment=ATHENA_HELPER_SOCKET=/run/athena-helper/helper.sock\nReadWritePaths=-/run/athena-helper\n' \
        > "$STAGE/helper.conf"
    place 0644 "$STAGE/helper.conf" "$DROPIN_DIR/helper.conf"
    echo "  privileged helper files installed (opt-in); review /etc/athena-helper/helper.json"
fi

case "$AUTH_JOURNAL" in
    on)
        getent group systemd-journal >/dev/null \
            || { echo "this host has no systemd-journal group; authentication events cannot be enabled" >&2; exit 1; }
        place 0644 "$AUTH_JOURNAL_SRC" "$AUTH_JOURNAL_DST"
        echo "  authentication events enabled: the agent may read the system journal (group systemd-journal)"
        ;;
    off)
        rm -f "$AUTH_JOURNAL_DST"
        echo "  authentication events disabled; list_auth_events will report the gap"
        ;;
    *)
        if [[ -f "$AUTH_JOURNAL_DST" ]]; then
            echo "  authentication events stay enabled (pass --no-auth-journal to remove)"
        else
            echo "  authentication events not enabled (pass --auth-journal to opt in)"
        fi
        ;;
esac

case "$USER_PATHS_MODE" in
    set)
        BIND_LIST="$(printf -- '-%s ' "${SORTED_USER_PATHS[@]}")"
        sed "s|@USER_PATHS@|${BIND_LIST% }|" "$USER_PATHS_TEMPLATE" > "$STAGE/user-paths.conf"
        place 0644 "$STAGE/user-paths.conf" "$USER_PATHS_DST"
        echo "  per-user paths opted in, read-only (recorded on enrolment):"
        printf '    %s\n' "${SORTED_USER_PATHS[@]}"
        echo "  each file must be readable by athena-node, e.g. setfacl -m u:athena-node:r FILE"
        ;;
    clear)
        rm -f "$USER_PATHS_DST"
        echo "  per-user paths removed; home directories are hidden again"
        echo "  also narrow the scope in core: DELETE /api/v1/nodes/NODE_ID/user-paths"
        ;;
    *)
        if [[ -f "$USER_PATHS_DST" ]]; then
            echo "  per-user paths stay opted in (pass --no-user-paths to remove)"
        fi
        ;;
esac

systemctl daemon-reload
for unit in "${UNITS[@]}"; do
    systemctl restart "$unit.service"
done
echo "  started; checking that everything stays up"
if ! stay_up "${UNITS[@]}"; then
    echo "  not everything stayed running:" >&2
    for unit in "${UNITS[@]}"; do
        systemctl --no-pager --lines=10 status "$unit.service" >&2 || true
    done
    exit 1
fi
# Only now, so that a host that restarts in the middle does not start an unconfirmed first install.
ENABLING=1
for unit in "${UNITS[@]}"; do
    systemctl enable "$unit.service" >/dev/null
done
ROLL_BACK=0
NEW_DIRS=""
for unit in "${UNITS[@]}"; do
    echo "  $unit is active, version $("/usr/local/bin/$unit" version)"
done
# Earlier installs left a copy in the agent's directory. rm drops the name, never a link's target.
rm -f "$STATE_DIR/binary-provenance" \
    || echo "  could not remove the old $STATE_DIR/binary-provenance; ignore its contents" >&2
