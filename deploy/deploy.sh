#!/usr/bin/env bash
set -euo pipefail

_host_file="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.deploy-host"
_host_from_file=""
if [[ -r "$_host_file" ]]; then _host_from_file="$(tr -d '[:space:]' < "$_host_file")"; fi
HOST="${ATHENA_DEPLOY_HOST:-$_host_from_file}"
REMOTE_DIR="${ATHENA_REMOTE_DIR:-athena}"
DRY_RUN=0; ALLOW_DIRTY=0; NO_BUILD=0; ASSUME_YES=0
RELEASE_TAG=""; SKIP_VERIFY_REASON=""
CORE_IMAGE=""; EXECUTOR_IMAGE=""; WEB_IMAGE=""; VERIFICATION_RECORD=""

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$REPO_ROOT/deploy/scripts/release-verify.sh"

if [[ -t 1 ]]; then
  B=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GRN=$'\033[32m'; YLW=$'\033[33m'; RST=$'\033[0m'
else
  B=""; DIM=""; RED=""; GRN=""; YLW=""; RST=""
fi
step() { printf "\n%s==>%s %s\n" "$B" "$RST" "$*"; }
info() { printf "    %s\n" "$*"; }
warn() { printf "%s !!  %s%s\n" "$YLW" "$*" "$RST"; }
ok()   { printf "%s ✓   %s%s\n" "$GRN" "$*" "$RST"; }
die()  { printf "%s ✗   %s%s\n" "$RED" "$*" "$RST" >&2; exit 1; }
usage() {
  cat <<'EOF'
Athena deployment over SSH.

Syncs this repository to a remote host, builds the images there, and brings the
stack up. Building remotely avoids cross-architecture image transfer and keeps the
deployment reproducible from source.

  ./deploy/deploy.sh                     deploy to the default host
  ./deploy/deploy.sh status              what is running, and at which commit
  ./deploy/deploy.sh logs api            follow one service
  ./deploy/deploy.sh doctor              run athena doctor remotely
  ./deploy/deploy.sh bootstrap           mint an admin bootstrap token
  ./deploy/deploy.sh down                stop the stack (database volume preserved)
  ./deploy/deploy.sh --host box deploy   target another host
  ./deploy/deploy.sh --release v1.2.0    deploy signed release images instead of building

Options: --dry-run  --allow-dirty  --no-build  --yes  --remote-dir PATH
         --release TAG  --skip-verify REASON

With --release, the images listed in the release's athena-images.txt are checked
before anything reaches the host: the manifest and every image must carry a
Sigstore signature, and every image SLSA provenance, from the repository and
workflow pinned in deploy/release-identity.env. Any failure stops the deploy.
This needs cosign and an authenticated gh locally; run as root, it accepts them only
from directories that only root can change. --skip-verify REASON deploys
the release unverified (for air-gapped installs); the reason is printed, sent to
syslog, and recorded on the host in RELEASE_VERIFICATION.

Secrets are generated on the remote on first deploy, never overwritten, never
transferred, never committed. Back up deploy/secrets/master_key out of band: without
it, every stored secret is unrecoverable.

EOF
}

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10)

remote() {
  if (( DRY_RUN )); then
    printf "%s[dry-run] %s%s\n" "$DIM" "$*" "$RST"
    return 0
  fi
  "${SSH[@]}" "$HOST" "cd ~/$REMOTE_DIR/deploy && $*"
}

remote_script() {
  local script="$1"
  if (( DRY_RUN )); then
    printf "%s[dry-run] ssh %s bash -s < %s%s\n" "$DIM" "$HOST" "$script" "$RST"
    return 0
  fi
  "${SSH[@]}" "$HOST" "bash -s" < "$script"
}

COMMAND=""
declare -a EXTRA=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --host|-H)     HOST="$2"; shift 2 ;;
    --remote-dir)  REMOTE_DIR="$2"; shift 2 ;;
    --dry-run|-n)  DRY_RUN=1; shift ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --no-build)    NO_BUILD=1; shift ;;
    --yes|-y)      ASSUME_YES=1; shift ;;
    --release)     RELEASE_TAG="${2:-}"; shift; [[ $# -gt 0 ]] && shift ;;
    --skip-verify) SKIP_VERIFY_REASON="${2:-}"
                   [[ -n "$SKIP_VERIFY_REASON" && "$SKIP_VERIFY_REASON" != -* ]] \
                     || die "--skip-verify needs a reason, e.g. --skip-verify 'air-gapped site'"
                   shift 2 ;;
    -h|--help)     usage; exit 0 ;;
    deploy|status|logs|doctor|bootstrap|down|secrets)
                   COMMAND="$1"; shift; [[ $# -gt 0 ]] && EXTRA=("$@"); break ;;
    *)             die "Unknown argument: $1 (try --help)" ;;
  esac
done
COMMAND="${COMMAND:-deploy}"
if [[ -n "$SKIP_VERIFY_REASON" && -z "$RELEASE_TAG" ]]; then
  die "--skip-verify only applies to --release; source builds have no release signature to skip"
fi
if [[ -n "$RELEASE_TAG" ]]; then
  release_valid_tag "$RELEASE_TAG" || die "--release needs a tag such as v1.2.0, got '$RELEASE_TAG'"
fi

preflight() {
  step "Preflight"
  command -v rsync >/dev/null || die "rsync not found locally"

  [[ -n "$HOST" ]] || die "No deploy host. Use --host, ATHENA_DEPLOY_HOST, or deploy/.deploy-host"
  "${SSH[@]}" "$HOST" true 2>/dev/null \
    || die "Cannot reach '$HOST' over SSH. Check ~/.ssh/config and that the host is up."
  ok "SSH to $HOST"

  local report; report="$("${SSH[@]}" "$HOST" "bash -s" < "$REPO_ROOT/deploy/scripts/remote-info.sh")"
  case "$report" in
    "MISSING docker")            die "Docker is not installed on $HOST." ;;
    "MISSING compose")           die "Docker Compose v2 is unavailable on $HOST." ;;
    "MISSING docker-permission") die "The remote user cannot reach the Docker daemon. Add it to the docker group." ;;
    OK*) ;;
    *) die "Unexpected preflight response: $report" ;;
  esac

  local version free_gb busy
  version="$(cut -f2 <<<"$report")"
  free_gb="$(cut -f3 <<<"$report")"
  busy="$(cut -f4 <<<"$report")"
  ok "Remote ready — $version, ${free_gb}GB free on /"
  if [[ "$free_gb" =~ ^[0-9]+$ ]] && (( free_gb < 5 )); then
    warn "Only ${free_gb}GB free on the remote; image builds may fail."
  fi
  if [[ -n "$busy" && "$busy" != "none" ]]; then
    die "Port(s) ${busy} are already in use on ${HOST}. Change ATHENA_WEB_PORT or
    ATHENA_API_PORT in ~/${REMOTE_DIR}/deploy/.env, then deploy again."
  fi

  if [[ -d "$REPO_ROOT/.git" ]]; then
    if (( ! ALLOW_DIRTY )) && [[ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]]; then
      die "Working tree is dirty. Commit first, or pass --allow-dirty."
    fi
    ok "Deploying $(git -C "$REPO_ROOT" rev-parse --short HEAD)$( (( ALLOW_DIRTY )) && echo ' (dirty)')"
  fi
}

verify_release() {
  step "Verifying release $RELEASE_TAG"
  release_identity_load "$REPO_ROOT/deploy/release-identity.env" || die "Release identity is not usable."
  info "Expected signer: $(release_signer_identity "$RELEASE_TAG")"

  local workdir; workdir="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$workdir'" EXIT
  release_find_tool gh "fetch release $RELEASE_TAG's image manifest" || die "gh is needed to fetch release $RELEASE_TAG's image manifest. Install it and run gh auth login."
  "$RELEASE_TOOL" release download "$RELEASE_TAG" --repo "$ATHENA_RELEASE_REPOSITORY" --dir "$workdir" \
      --pattern athena-images.txt --pattern athena-images.txt.sigstore.json \
    || die "Could not download athena-images.txt for $RELEASE_TAG from $ATHENA_RELEASE_REPOSITORY."

  local manifest="$workdir/athena-images.txt" lines component ref
  if [[ -n "$SKIP_VERIFY_REASON" ]]; then
    release_log_skip "release $RELEASE_TAG images" "$SKIP_VERIFY_REASON"
    VERIFICATION_RECORD="UNVERIFIED $RELEASE_TAG skipped by ${USER:-unknown} at $(date -u +%Y-%m-%dT%H:%M:%SZ): $SKIP_VERIFY_REASON"
  else
    release_verify_blob "$manifest" "$manifest.sigstore.json" "$RELEASE_TAG" \
      || die "The image manifest for $RELEASE_TAG is not signed by the pinned release workflow. Not deploying."
    ok "Image manifest signed by the release workflow"
  fi

  lines="$(release_read_manifest "$manifest")" || die "The image manifest for $RELEASE_TAG is malformed. Not deploying."
  while read -r component ref; do
    if [[ -z "$SKIP_VERIFY_REASON" ]]; then
      release_verify_image "$ref" "$RELEASE_TAG" \
        || die "The $component image failed verification. Not deploying."
      ok "$component: signature and SLSA provenance verified"
    fi
    case "$component" in
      core)     CORE_IMAGE="$ref" ;;
      executor) EXECUTOR_IMAGE="$ref" ;;
      web)      WEB_IMAGE="$ref" ;;
    esac
  done <<<"$lines"

  if [[ -z "$SKIP_VERIFY_REASON" ]]; then
    VERIFICATION_RECORD="VERIFIED $RELEASE_TAG signer $(release_signer_identity "$RELEASE_TAG") at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  fi
  info "core:     $CORE_IMAGE"
  info "executor: $EXECUTOR_IMAGE"
  info "web:      $WEB_IMAGE"
}

release_compose() {
  printf 'ATHENA_CORE_IMAGE=%q ATHENA_EXECUTOR_IMAGE=%q ATHENA_WEB_IMAGE=%q docker compose -f compose.yaml -f compose.release.yaml' \
    "$CORE_IMAGE" "$EXECUTOR_IMAGE" "$WEB_IMAGE"
}

confirm_first_deploy() {
  (( ASSUME_YES || DRY_RUN )) && return 0
  local exists
  exists="$("${SSH[@]}" "$HOST" "test -d ~/$REMOTE_DIR/deploy/secrets && echo yes || echo no" 2>/dev/null || echo no)"
  [[ "$exists" == "yes" ]] && return 0

  echo
  warn "First deploy to $HOST (~/$REMOTE_DIR)."
  info "This creates the directory, generates secrets there, builds images, and starts containers."
  read -r -p "    Continue? [y/N] " reply
  [[ "$reply" =~ ^[Yy]$ ]] || die "Aborted."
}

sync_source() {
  step "Syncing source to $HOST:~/$REMOTE_DIR"
  (( DRY_RUN )) || "${SSH[@]}" "$HOST" "mkdir -p ~/$REMOTE_DIR"

  local args=(-az --delete --human-readable
    --exclude '.git/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '.pytest_cache/'
    --exclude 'node_modules/' --exclude '.venv/' --exclude '.nuxt/' --exclude '.output/'
    --exclude 'deploy/secrets/'
    --exclude 'deploy/.env')
  (( DRY_RUN )) && args+=(--dry-run)

  rsync "${args[@]}" \
    "$REPO_ROOT/core" "$REPO_ROOT/executor" "$REPO_ROOT/web" \
    "$REPO_ROOT/deploy" "$REPO_ROOT/docs" \
    "$HOST:$REMOTE_DIR/"

  local sha; sha="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  (( DRY_RUN )) || "${SSH[@]}" "$HOST" "printf '%s\n' '$sha' > ~/$REMOTE_DIR/DEPLOYED_SHA"
  ok "Source synced"
}

do_deploy() {
  preflight
  if [[ -n "$RELEASE_TAG" ]]; then verify_release; fi
  confirm_first_deploy
  sync_source

  step "Secrets"
  remote "bash scripts/gen-secrets.sh"

  if [[ -n "$RELEASE_TAG" ]]; then
    step "Pulling release $RELEASE_TAG images on $HOST, by digest"
    remote "$(release_compose) pull db-bootstrap migrate api worker sandbox-runner scheduler signer egress-proxy executor-egress executor web"
    (( DRY_RUN )) || printf '%s\n' "$VERIFICATION_RECORD" \
      | "${SSH[@]}" "$HOST" "cat > ~/$REMOTE_DIR/RELEASE_VERIFICATION"
    ok "Images pulled"

    step "Starting stack"
    remote "$(release_compose) up -d --no-build --remove-orphans"
  else
    if (( ! NO_BUILD )); then
      step "Building images on $HOST"
      remote "docker compose build"
      ok "Images built"
    fi
    (( DRY_RUN )) || "${SSH[@]}" "$HOST" \
      "printf 'SOURCE BUILD from the synced checkout; no release signature applies\n' > ~/$REMOTE_DIR/RELEASE_VERIFICATION"

    step "Starting stack"
    remote "docker compose up -d --remove-orphans"
  fi

  step "Waiting for the API"
  remote "bash scripts/wait-healthy.sh 120" || die "Deployment did not converge."
  ok "API healthy"

  step "Post-deploy checks"
  remote "docker compose exec -T api athena doctor" || warn "athena doctor reported failures (above)"

  step "Admin account"
  remote "docker compose exec -T api athena bootstrap"

  local bind port base
  bind="$("${SSH[@]}" "$HOST" "grep -E '^ATHENA_WEB_BIND=' ~/$REMOTE_DIR/deploy/.env | cut -d= -f2" 2>/dev/null || echo 127.0.0.1)"
  port="$("${SSH[@]}" "$HOST" "grep -E '^ATHENA_WEB_PORT=' ~/$REMOTE_DIR/deploy/.env | cut -d= -f2" 2>/dev/null || echo 8080)"
  base="$("${SSH[@]}" "$HOST" "grep -E '^ATHENA_BASE_PATH=' ~/$REMOTE_DIR/deploy/.env | cut -d= -f2" 2>/dev/null || echo /)"

  step "Done"
  ok "Deployed to $HOST"
  info "Dashboard: http://${bind:-127.0.0.1}:${port:-8080}${base:-/}"
  if [[ "${bind:-127.0.0.1}" == "127.0.0.1" ]]; then
    info "Bound to loopback. To reach it over the tailnet, set ATHENA_WEB_BIND in"
    # shellcheck disable=SC2088
    info "~/$REMOTE_DIR/deploy/.env to the host's tailnet IP and re-run deploy."
  fi
}

case "$COMMAND" in
  deploy)    do_deploy ;;
  status)    preflight
             remote "docker compose ps"
             (( DRY_RUN )) || "${SSH[@]}" "$HOST" "sed 's/^/    deployed sha: /' ~/$REMOTE_DIR/DEPLOYED_SHA 2>/dev/null || true"
             (( DRY_RUN )) || "${SSH[@]}" "$HOST" "sed 's/^/    release: /' ~/$REMOTE_DIR/RELEASE_VERIFICATION 2>/dev/null || true" ;;
  logs)      remote "docker compose logs -f --tail 100 ${EXTRA[*]-}" ;;
  doctor)    remote "docker compose exec -T api athena doctor" ;;
  bootstrap) remote "docker compose exec -T api athena bootstrap" ;;
  down)      remote "docker compose down"; ok "Stopped. The database volume is preserved." ;;
  secrets)   remote "bash scripts/gen-secrets.sh" ;;
  *)         die "Unknown command: $COMMAND" ;;
esac
