#!/usr/bin/env bash

RELEASE_COMPONENTS=(core executor web)
RELEASE_IDENTITY_ARGS=()

release_fail() {
    printf 'release verification FAILED: %s\n' "$*" >&2
    return 1
}

release_escape_regexp() {
    local text=$1 escaped="" char i
    local special="][\\.*^\$()+?{}|"
    for ((i = 0; i < ${#text}; i++)); do
        char=${text:i:1}
        if [[ $special == *"$char"* ]]; then
            escaped+="\\$char"
        else
            escaped+=$char
        fi
    done
    printf '%s\n' "$escaped"
}

release_identity_load() {
    local file="$1" key value
    [[ -r "$file" ]] || {
        release_fail "release identity file $file is missing or unreadable; it pins which repository and workflow may sign Athena releases"
        return 1
    }
    ATHENA_RELEASE_REPOSITORY=""; ATHENA_RELEASE_WORKFLOW=""
    ATHENA_RELEASE_OIDC_ISSUER=""; ATHENA_RELEASE_REGISTRY=""
    while IFS='=' read -r key value || [[ -n "$key" ]]; do
        [[ -z "$key" ]] && continue
        case "$key" in
            ATHENA_RELEASE_REPOSITORY|ATHENA_RELEASE_WORKFLOW|ATHENA_RELEASE_OIDC_ISSUER|ATHENA_RELEASE_REGISTRY)
                printf -v "$key" '%s' "$value" ;;
            *) release_fail "unknown key '$key' in $file"; return 1 ;;
        esac
    done < "$file"
    [[ "$ATHENA_RELEASE_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] \
        || { release_fail "ATHENA_RELEASE_REPOSITORY in $file must be owner/repo"; return 1; }
    [[ "$ATHENA_RELEASE_WORKFLOW" =~ ^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$ ]] \
        || { release_fail "ATHENA_RELEASE_WORKFLOW in $file must be .github/workflows/<file>.yml"; return 1; }
    [[ "$ATHENA_RELEASE_OIDC_ISSUER" =~ ^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._/-]*)?$ ]] \
        || { release_fail "ATHENA_RELEASE_OIDC_ISSUER in $file must be an https URL"; return 1; }
    [[ "$ATHENA_RELEASE_REGISTRY" =~ ^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$ ]] \
        || { release_fail "ATHENA_RELEASE_REGISTRY in $file must be a lowercase registry path"; return 1; }
}

release_valid_tag() {
    [[ "$1" =~ ^v[0-9][A-Za-z0-9._-]*$ ]]
}

release_signer_identity() {
    printf 'https://github.com/%s/%s@refs/tags/%s' \
        "$ATHENA_RELEASE_REPOSITORY" "$ATHENA_RELEASE_WORKFLOW" "$1"
}

release_signer_identity_regexp() {
    printf '^%s@refs/tags/v[0-9][A-Za-z0-9._-]*$' \
        "$(release_escape_regexp "https://github.com/$ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW")"
}

release_identity_args() {
    local tag="${1:-}"
    RELEASE_IDENTITY_ARGS=()
    if [[ -n "$tag" ]]; then
        release_valid_tag "$tag" || { release_fail "'$tag' is not a release tag (expected vX.Y.Z)"; return 1; }
        RELEASE_IDENTITY_ARGS+=(--certificate-identity "$(release_signer_identity "$tag")")
    else
        RELEASE_IDENTITY_ARGS+=(--certificate-identity-regexp "$(release_signer_identity_regexp)")
    fi
    RELEASE_IDENTITY_ARGS+=(--certificate-oidc-issuer "$ATHENA_RELEASE_OIDC_ISSUER")
}

# Prints why someone other than root could change a file or directory; prints nothing if only root can.
# command -p: these checks must not themselves run a tool found on the caller's PATH.
release_not_root_only() {
    local path="$1" mode owner acl
    read -r mode _ owner _ <<< "$(command -p ls -ldn "$path" 2>/dev/null)"
    if [[ -z "$mode" ]]; then
        echo "cannot be read"
    elif [[ "$owner" != 0 ]]; then
        echo "is owned by uid $owner, not root"
    elif [[ "$mode" != l* && ( "${mode:5:1}" == w || "${mode:8:1}" == w ) ]]; then
        echo "is writable by group or others ($mode)"
    elif [[ "$(command -p uname -s)" == Darwin ]]; then
        acl="$(command -p ls -lde "$path")"
        if [[ "$acl" =~ \ allow\ [a-z_,]*(write|append|delete|add_|chown) ]]; then
            echo "has an access control entry that allows changes"
        fi
    fi
}

# Checks an executable, every directory above it, and the same for each symbolic link on the way to
# the real file. Prints the first problem.
release_untrusted_executable() {
    local rest="${1#/}" at="" part next link problem links=0
    [[ "$1" == /* ]] || { echo "$1 is not an absolute path"; return; }
    problem="$(release_not_root_only /)"
    [[ -z "$problem" ]] || { echo "/ $problem"; return; }
    while [[ -n "$rest" ]]; do
        part="${rest%%/*}"
        if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
        case "$part" in
            ""|.) continue ;;
            ..) at="${at%/*}"; continue ;;
        esac
        next="$at/$part"
        problem="$(release_not_root_only "$next")"
        [[ -z "$problem" ]] || { echo "$next $problem"; return; }
        if [[ -L "$next" ]]; then
            (( ++links <= 40 )) || { echo "$1 has too many symbolic links"; return; }
            link="$(command -p readlink "$next")"
            [[ "$link" != /* ]] || at=""
            rest="$link${rest:+/$rest}"
        else
            at="$next"
        fi
    done
    [[ -f "$at" && -x "$at" ]] || echo "$at is not an executable file"
}

# Sets RELEASE_TOOL to the absolute path to run. As root, a tool that another account could replace
# is refused: it would run as root, and could approve anything.
release_find_tool() {
    local name="$1" problem
    RELEASE_TOOL="$(type -P "$name")" || {
        release_fail "'$name' is not installed; it is needed to $2. Install it, or pass --skip-verify REASON on an air-gapped host"
        return 1
    }
    (( EUID == 0 )) || return 0
    problem="$(release_untrusted_executable "$RELEASE_TOOL")"
    [[ -z "$problem" ]] || {
        release_fail "not running $RELEASE_TOOL as root: $problem, so another account could replace it. Install $name in a directory that only root can change; deploy/node/README.md shows how"
        return 1
    }
}

# As root, cosign must not take its trust roots from the calling user's home or environment either.
release_run_cosign() (
    release_find_tool cosign "check Sigstore signatures" || exit 1
    if (( EUID == 0 )); then
        while read -r name; do
            case "$name" in SIGSTORE_*|TUF_*|COSIGN_*) unset "$name" ;; esac
        done <<< "$(compgen -e)"
        export HOME=~root
    fi
    "$RELEASE_TOOL" "$@"
)

release_verify_blob() {
    local file="$1" bundle="$2" tag="${3:-}"
    release_find_tool cosign "check Sigstore signatures" || return 1
    [[ -f "$file" ]] || { release_fail "$file not found"; return 1; }
    [[ -f "$bundle" ]] || {
        release_fail "signature bundle $bundle not found; download it from the same release as $file"
        return 1
    }
    release_identity_args "$tag" || return 1
    if ! release_run_cosign verify-blob --bundle "$bundle" "${RELEASE_IDENTITY_ARGS[@]}" "$file" >/dev/null; then
        release_fail "$file is not signed by $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW (cosign verify-blob rejected it)"
        return 1
    fi
}

release_verify_image() {
    local ref="$1" tag="$2" gh
    release_find_tool cosign "check Sigstore signatures" || return 1
    release_find_tool gh "check SLSA build provenance" || return 1
    gh="$RELEASE_TOOL"
    release_identity_args "$tag" || return 1
    if ! release_run_cosign verify "${RELEASE_IDENTITY_ARGS[@]}" "$ref" >/dev/null; then
        release_fail "$ref is not signed by $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW at $tag (cosign verify rejected it)"
        return 1
    fi
    if ! "$gh" attestation verify "oci://$ref" \
            --repo "$ATHENA_RELEASE_REPOSITORY" \
            --signer-workflow "$ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW" \
            --source-ref "refs/tags/$tag" \
            --cert-oidc-issuer "$ATHENA_RELEASE_OIDC_ISSUER" \
            --bundle-from-oci >/dev/null; then
        release_fail "$ref has no SLSA provenance from $ATHENA_RELEASE_REPOSITORY/$ATHENA_RELEASE_WORKFLOW at $tag (gh attestation verify rejected it)"
        return 1
    fi
}

release_read_manifest() {
    local file="$1" component ref extra pattern seen=" "
    [[ -f "$file" ]] || { release_fail "release image manifest $file not found"; return 1; }
    while read -r component ref extra || [[ -n "$component" ]]; do
        [[ -z "$component" ]] && continue
        [[ -z "$extra" ]] || { release_fail "malformed line in $file: $component $ref $extra"; return 1; }
        case " ${RELEASE_COMPONENTS[*]} " in
            *" $component "*) ;;
            *) release_fail "unknown component '$component' in $file"; return 1 ;;
        esac
        [[ "$seen" != *" $component "* ]] || { release_fail "$component is listed twice in $file"; return 1; }
        pattern="^$(release_escape_regexp "$ATHENA_RELEASE_REGISTRY")/athena-${component}@sha256:[0-9a-f]{64}\$"
        [[ "$ref" =~ $pattern ]] || {
            release_fail "$component image '$ref' is not $ATHENA_RELEASE_REGISTRY/athena-$component pinned by digest"
            return 1
        }
        seen+="$component "
        printf '%s %s\n' "$component" "$ref"
    done < "$file"
    for component in "${RELEASE_COMPONENTS[@]}"; do
        [[ "$seen" == *" $component "* ]] || { release_fail "$file does not list the $component image"; return 1; }
    done
}

release_log_skip() {
    local what="$1" reason="$2" who
    who="${SUDO_USER:-${USER:-$(id -un 2>/dev/null || echo unknown)}}"
    printf '!!  RELEASE VERIFICATION SKIPPED for %s by %s: %s\n' "$what" "$who" "$reason" >&2
    printf '!!  Nothing has checked that this artifact was built and signed by %s/%s.\n' \
        "${ATHENA_RELEASE_REPOSITORY:-the pinned repository}" "${ATHENA_RELEASE_WORKFLOW:-release workflow}" >&2
    if command -v logger >/dev/null 2>&1; then
        logger -t athena-release-verify "verification skipped for $what by $who: $reason" 2>/dev/null || true
    fi
}
