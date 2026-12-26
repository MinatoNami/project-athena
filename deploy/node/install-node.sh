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
    echo "                       [--auth-journal | --no-auth-journal]" >&2
    echo "                       [--user-path /home/USER/FILE.json ... | --no-user-paths]" >&2
    echo "       (a token is not needed when this host is already enrolled)" >&2
    exit 2
fi
[[ -f "$BIN_SRC" ]] || { echo "agent binary not found at $BIN_SRC" >&2; exit 1; }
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

STAGED_BIN="$(mktemp)"
STAGED_PROVENANCE=""
trap 'rm -f "$STAGED_BIN" ${STAGED_PROVENANCE:+"$STAGED_PROVENANCE"}' EXIT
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

[[ $EUID -eq 0 ]] || { echo "run as root: the agent needs a service account and a unit file" >&2; exit 1; }

if ! id athena-node >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin athena-node
    echo "  created service account athena-node"
fi

install -m 0755 "$STAGED_BIN" /usr/local/bin/athena-node
install -m 0644 "$UNIT_SRC" /etc/systemd/system/athena-node.service
install -d -m 0700 -o athena-node -g athena-node /var/lib/athena-node

# The agent owns /var/lib/athena-node, so root must not write there: a planted symlink would be
# followed. The provenance record lives where the agent cannot write or replace it.
install -d -m 0755 -o root -g root /etc/athena-node
STAGED_PROVENANCE="$(mktemp /etc/athena-node/.binary-provenance.XXXXXX)"
printf '%s\n' "$PROVENANCE" > "$STAGED_PROVENANCE"
chmod 0644 "$STAGED_PROVENANCE"
mv -f "$STAGED_PROVENANCE" /etc/athena-node/binary-provenance
# Earlier installs left a copy in the agent's directory. rm drops the name, never a link's target.
rm -f /var/lib/athena-node/binary-provenance \
    || echo "  could not remove the old /var/lib/athena-node/binary-provenance; ignore its contents" >&2

case "$USER_PATHS_MODE" in
    set)
        install -d -m 0755 /etc/athena-node
        printf '%s\n' "$WANTED_USER_PATHS" > "$USER_PATHS_LIST.tmp"
        chmod 0644 "$USER_PATHS_LIST.tmp"
        mv "$USER_PATHS_LIST.tmp" "$USER_PATHS_LIST"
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
fi

install -d -m 0755 /etc/systemd/system/athena-node.service.d
if [[ -n "$DOCKER_PROXY" ]]; then
    printf '[Service]\nEnvironment=DOCKER_HOST=%s\n' "$DOCKER_PROXY" \
        > /etc/systemd/system/athena-node.service.d/docker.conf
    echo "  container inventory via $DOCKER_PROXY (read-only; no docker group)"
else
    printf '[Service]\nEnvironment=DOCKER_HOST=\n' \
        > /etc/systemd/system/athena-node.service.d/docker.conf
    echo "  container inventory disabled; the gap will be reported, not hidden"
fi

case "$AUTH_JOURNAL" in
    on)
        getent group systemd-journal >/dev/null \
            || { echo "this host has no systemd-journal group; authentication events cannot be enabled" >&2; exit 1; }
        install -m 0644 "$AUTH_JOURNAL_SRC" "$AUTH_JOURNAL_DST"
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
        sed "s|@USER_PATHS@|${BIND_LIST% }|" "$USER_PATHS_TEMPLATE" > "$USER_PATHS_DST"
        chmod 0644 "$USER_PATHS_DST"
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
systemctl enable athena-node >/dev/null
systemctl restart athena-node

sleep 1
if systemctl is-active --quiet athena-node; then
    echo "  athena-node is active, version $(/usr/local/bin/athena-node version)"
else
    echo "  athena-node FAILED to start:" >&2
    systemctl --no-pager --lines=10 status athena-node >&2 || true
    exit 1
fi
