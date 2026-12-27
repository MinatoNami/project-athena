#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p secrets
chmod 700 secrets

SECRET_MODE=640

gen() {
    local name="$1"; shift
    if [[ -s "secrets/$name" ]]; then
        echo "  keep    $name"
        return 0
    fi
    ( set -o noclobber; "$@" > "secrets/$name" )
    echo "  create  $name"
}

gen db_password           openssl rand -base64 32
gen migrate_db_password   openssl rand -base64 32
gen api_db_password       openssl rand -base64 32
gen worker_db_password    openssl rand -base64 32
gen scheduler_db_password openssl rand -base64 32
gen signer_db_password    openssl rand -base64 32
gen executor_db_password  openssl rand -base64 32
gen egress_proxy_db_password openssl rand -base64 32
gen sandbox_runner_db_password openssl rand -base64 32
gen executor_egress_db_password openssl rand -base64 32
gen sandbox_runner_secret openssl rand -base64 48
gen signer_api_secret     openssl rand -base64 48
gen signer_worker_secret  openssl rand -base64 48
gen session_secret        openssl rand -base64 48
gen master_key            openssl rand -base64 32

if [[ -s secrets/grant_private_key ]]; then
    echo "  keep    grant keypair"
else
    ( set -o noclobber; openssl genpkey -algorithm ed25519 -out secrets/grant_private_key )
    openssl pkey -in secrets/grant_private_key -pubout -outform DER | tail -c 32 > secrets/grant_public_key
    echo "  create  grant keypair"
fi

if [[ -s secrets/mandate_private_key ]]; then
    echo "  keep    mandate keypair"
else
    ( set -o noclobber; openssl genpkey -algorithm ed25519 -out secrets/mandate_private_key )
    openssl pkey -in secrets/mandate_private_key -pubout -outform DER | tail -c 32 > secrets/mandate_public_key
    echo "  create  mandate keypair"
fi

if [[ -s secrets/executor_private_key ]]; then
    echo "  keep    executor sealing keypair"
else
    ( set -o noclobber; openssl genpkey -algorithm x25519 -out secrets/executor_private_key )
    openssl pkey -in secrets/executor_private_key -pubout -outform DER | tail -c 32 > secrets/executor_public_key
    echo "  create  executor sealing keypair"
fi

if [[ -s secrets/node_signing_key ]]; then
    echo "  keep    node signing key"
else
    ( set -o noclobber; openssl genpkey -algorithm ed25519 -out secrets/node_signing_key )
    echo "  create  node signing key"
fi

if [[ -e secrets/forge_read_token ]]; then
    echo "  keep    forge_read_token"
else
    : > secrets/forge_read_token
    echo "  create  forge_read_token (empty: open pull requests are not checked until a read-only token is written here)"
fi

for cloud in cloud_aws_default cloud_azure_default cloud_gcp_default; do
    if [[ -e "secrets/$cloud" ]]; then
        echo "  keep    $cloud"
    else
        : > "secrets/$cloud"
        echo "  create  $cloud (empty: cloud scans with this profile fail until the sandbox runner's credential is written here)"
    fi
done

chmod "$SECRET_MODE" secrets/* 2>/dev/null || true

if [[ ! -f .env ]]; then
    cp .env.example .env
    secret_gid="$(id -g)"
    gid=""
    if [[ "$(uname -s)" == "Darwin" ]]; then
        gid=0
    elif [[ -S /var/run/docker.sock ]]; then
        gid="$(stat -c %g /var/run/docker.sock 2>/dev/null || echo 0)"
    fi
    if [[ -z "$gid" || "$gid" == "$secret_gid" ]]; then
        gid=65534
    fi
    sed -e "s/^DOCKER_SOCKET_GID=.*/DOCKER_SOCKET_GID=${gid}/" \
        -e "s/^ATHENA_SECRET_GID=.*/ATHENA_SECRET_GID=${secret_gid}/" .env > .env.tmp
    mv .env.tmp .env
    echo "  create  .env (secret gid ${secret_gid}, docker socket gid ${gid})"
else
    if ! grep -q "^ATHENA_SECRET_GID=" .env; then
        echo "ATHENA_SECRET_GID=$(id -g)" >> .env
        echo "  update  .env (added secret gid $(id -g))"
    else
        echo "  keep    .env"
    fi
fi
