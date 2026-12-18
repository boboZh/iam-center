#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077

if [ ! -f .env ]; then
    volumes=$(docker volume ls --filter label=com.docker.compose.project=iam-center -q)
    if [ -e deploy/redis/users.acl ] || [ -n "$volumes" ]; then
        echo "已有 IAM 数据或 ACL，请先恢复原来的 .env。" >&2
        exit 1
    fi
    {
        echo 'DB_PORT=15432'
        echo 'REDIS_PORT=16379'
        for key in POSTGRES_PASSWORD DB_PASSWORD REDIS_PASSWORD FORM_AUTH_READER_PASSWORD; do
            password=$(openssl rand -hex 32)
            printf '%s=%s\n' "$key" "$password"
        done
    } > .env
fi

sha256_hex() {
    openssl dgst -sha256 -binary | od -An -v -tx1 | tr -d ' \n'
}

# Only read the generated hex passwords. Never execute .env as shell code.
password_hash() {
    value=$(sed -n "s/^$1=//p" .env)
    if ! printf '%s\n' "$value" | grep -Eq '^[0-9a-f]{64}$'; then
        echo ".env 中的 $1 应为 64 位小写十六进制字符串。" >&2
        exit 1
    fi
    printf '%s' "$value" | sha256_hex
}

iam_hash=$(password_hash REDIS_PASSWORD)
form_hash=$(password_hash FORM_AUTH_READER_PASSWORD)
acl=deploy/redis/users.acl
applied="$acl.applied.sha256"
rendered=$(sed -e "s/__IAM_HASH__/$iam_hash/" -e "s/__FORM_HASH__/$form_hash/" "$acl.template")
target_hash=$(printf '%s\n' "$rendered" | sha256_hex)
if [ ! -f "$applied" ] || [ "$(cat "$applied")" != "$target_hash" ] ||
   [ ! -f "$acl" ] || [ "$(sha256_hex < "$acl")" != "$target_hash" ]; then
    # A failed health check may leave either ACL active, even after a rollback.
    rm -f "$applied"
    # Redis runs under its own UID in the container. This file contains hashes only.
    printf '%s\n' "$rendered" > "$acl"
    chmod 644 "$acl"
    # Redis reads the mounted ACL at startup.
    docker compose up -d --wait --force-recreate redis
    printf '%s\n' "$target_hash" > "$applied"
fi
docker compose up -d --wait
