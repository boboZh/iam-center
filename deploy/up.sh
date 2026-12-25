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
    env_tmp=$(mktemp .env.XXXXXX)
    trap 'rm -f "$env_tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    {
        echo 'DB_PORT=15432'
        echo 'REDIS_PORT=16379'
        for key in POSTGRES_PASSWORD DB_PASSWORD REDIS_PASSWORD FORM_AUTH_READER_PASSWORD; do
            password=$(openssl rand -hex 32)
            if [ "${#password}" -ne 64 ] || ! printf '%s\n' "$password" | grep -Eq '^[0-9a-f]{64}$'; then
                echo "生成的 $key 格式无效。" >&2
                exit 1
            fi
            printf '%s=%s\n' "$key" "$password"
        done
        echo 'IAM_ISSUER=https://auth.iam.test:8443'
        echo 'IAM_ADMIN_BFF_REDIRECT_URI=https://admin.iam.test:8443/bff/admin/callback'
        # Keep 21 random bytes and ensure all four platform password categories.
        random=$(openssl rand -base64 21)
        suffix=$(printf '%s' "$random" | tr '/+' '_-')
        if [ "${#suffix}" -ne 28 ] || ! printf '%s\n' "$suffix" | grep -Eq '^[A-Za-z0-9_-]{28}$'; then
            echo "生成的 IAM_BOOTSTRAP_ADMIN_PASSWORD 格式无效。" >&2
            exit 1
        fi
        printf 'IAM_BOOTSTRAP_ADMIN_PASSWORD=Aa1_%s\n' "$suffix"
        for key in IAM_ADMIN_BFF_CLIENT_SECRET IAM_JWK_KEK IAM_WECHAT_KEK; do
            random=$(openssl rand -base64 32)
            value=$(printf '%s' "$random" | tr '/+' '_-' | tr -d '=')
            if [ "${#value}" -ne 43 ] || ! printf '%s\n' "$value" | grep -Eq '^[A-Za-z0-9_-]{43}$'; then
                echo "生成的 $key 格式无效。" >&2
                exit 1
            fi
            printf '%s=%s\n' "$key" "$value"
        done
    } > "$env_tmp"
    # Publish the complete file without overwriting a concurrent installation.
    [ ! -d .env ] || exit 1
    ln "$env_tmp" .env
    rm -f "$env_tmp"
    trap - EXIT HUP INT TERM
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
# 可选的额外产品只读账号。先校验产品码，再把它用于变量名和 ACL 模式。
products=$(LC_ALL=C awk -F= '
    /^IAM_AUTH_READER_/ {
        code=$1
        sub(/^IAM_AUTH_READER_/, "", code)
        if (!sub(/_PASSWORD$/, "", code) || code !~ /^[A-Z][A-Z0-9_]*$/ ||
            length(code)>32 || code=="IAM_ADMIN" || code=="FORM" || seen[code]++) {
            print "额外 Redis 只读账号的产品编码无效、保留或重复" > "/dev/stderr"
            exit 1
        }
        print code
    }
' .env)
for product in $products; do
    reader_hash=$(password_hash "IAM_AUTH_READER_${product}_PASSWORD")
    if printf '%s\n' "$rendered" | grep -Fq "#$reader_hash"; then
        echo "请为 $product 使用独立的 Redis 只读密码。" >&2
        exit 1
    fi
    reader=$(printf '%s' "$product" | LC_ALL=C tr 'A-Z' 'a-z')
    line=$(sed -n "/^user form_auth_reader /{s/form_auth_reader/${reader}_auth_reader/;s/__FORM_HASH__/$reader_hash/;s/:FORM /:$product /;p;}" "$acl.template")
    [ -n "$line" ] || { echo "缺少 Redis 只读 ACL 模板。" >&2; exit 1; }
    rendered="$rendered
$line"
done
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
