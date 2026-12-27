#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
# Copying the template must not opt an environment into real SMS delivery.
test "$(grep '^IAM_SMS_ALIYUN_ENABLED=' deploy/.env.example)" = 'IAM_SMS_ALIYUN_ENABLED=false'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/deploy/redis" "$tmp/bin"
cp deploy/up.sh "$tmp/deploy/"
cp deploy/redis/users.acl.template "$tmp/deploy/redis/"
cd "$tmp"
export PATH="$PWD/bin:$PATH"

# Model a running Redis that only loads the ACL on recreation.
cat > bin/docker <<'MOCK'
#!/bin/sh
set -eu
case "$*" in
    "volume ls --filter label=com.docker.compose.project=iam-center -q") exit 0 ;;
    "compose up -d --wait --force-recreate redis")
        echo recreate >> calls
        if [ "${FAIL_AT:-}" = before_stop ]; then exit 1; fi
        cp deploy/redis/users.acl active.acl
        if [ "${FAIL_AT:-}" = healthcheck ]; then exit 1; fi
        ;;
    "compose up -d --wait") echo up >> calls ;;
    *) exit 2 ;;
esac
MOCK
chmod +x bin/docker

set_passwords() {
    printf 'REDIS_PASSWORD=%064d\nFORM_AUTH_READER_PASSWORD=%064d\n' 1 "$1" > .env
}

check_calls() {
    actual=$(paste -sd ',' calls)
    if [ "$actual" != "$1" ]; then
        echo "expected $1, got $actual" >&2
        exit 1
    fi
    : > calls
}

# Fail after the hex passwords have been written, then retry from scratch.
export REAL_OPENSSL="$(command -v openssl)"
cat > bin/openssl <<'MOCK'
#!/bin/sh
set -eu
if [ "$*" = "rand -base64 21" ] && [ "${SHORT_ADMIN:-}" = 1 ]; then
    printf 'short\n'
    exit 0
fi
if [ "$*" = "rand -base64 32" ]; then
    touch failed-base64
    exit 1
fi
exec "$REAL_OPENSSL" "$@"
MOCK
chmod +x bin/openssl
if SHORT_ADMIN=1 sh deploy/up.sh 2> admin-error; then exit 1; fi
grep -q IAM_BOOTSTRAP_ADMIN_PASSWORD admin-error
test ! -e .env
test ! -e calls
test -z "$(find . -name '.env.??????' -print)"
if sh deploy/up.sh; then exit 1; fi
test -f failed-base64
test ! -e .env
test ! -e calls
test -z "$(find . -name '.env.??????' -print)"
rm bin/openssl

sh deploy/up.sh
check_calls recreate,up
test -z "$(find . -name '.env.??????' -print)"
admin=$(sed -n 's/^IAM_BOOTSTRAP_ADMIN_PASSWORD=//p' .env)
printf '%s\n' "$admin" | grep -Eq '^[A-Za-z0-9_-]{16,32}$'
for category in '[A-Z]' '[a-z]' '[0-9]' '[_-]'; do
    printf '%s\n' "$admin" | grep -Eq "$category"
done
for key in IAM_ADMIN_BFF_CLIENT_SECRET IAM_JWK_KEK IAM_WECHAT_KEK; do
    grep -Eq "^$key=[A-Za-z0-9_-]{43}$" .env
done
for key in IAM_ISSUER IAM_ADMIN_BFF_REDIRECT_URI IAM_BOOTSTRAP_ADMIN_PASSWORD \
           IAM_ADMIN_BFF_CLIENT_SECRET IAM_JWK_KEK IAM_WECHAT_KEK; do
    test "$(grep -c "^$key=" .env)" -eq 1
done
grep -Fxq 'IAM_ISSUER=https://auth.iam.test:8443' .env
test "$(grep -c '^IAM_.*=' .env)" -eq 6
test "$(grep '^IAM_.*=' .env | cut -d= -f2- | sort -u | wc -l)" -eq 6
cp .env original.env
sh deploy/up.sh
check_calls up
cmp .env original.env

set_passwords 2
sh deploy/up.sh
check_calls recreate,up
sh deploy/up.sh
check_calls up

set_passwords 3
if FAIL_AT=before_stop sh deploy/up.sh; then exit 1; fi
check_calls recreate
if cmp -s active.acl deploy/redis/users.acl; then exit 1; fi
sh deploy/up.sh
check_calls recreate,up
cmp active.acl deploy/redis/users.acl
sh deploy/up.sh
check_calls up

echo 'user extra off' >> deploy/redis/users.acl.template
if FAIL_AT=healthcheck sh deploy/up.sh; then exit 1; fi
check_calls recreate
sh deploy/up.sh
check_calls recreate,up

# The new process may already be running when --wait fails.
set_passwords 4
if FAIL_AT=healthcheck sh deploy/up.sh; then exit 1; fi
check_calls recreate
set_passwords 3
sh deploy/up.sh
check_calls recreate,up
cmp active.acl deploy/redis/users.acl

# An installation from before digest tracking needs one verified recreation.
rm deploy/redis/users.acl.applied.sha256
sh deploy/up.sh
check_calls recreate,up
sh deploy/up.sh
check_calls up

# 错误的附加产品不能触发部署或改写生效中的 ACL。
for code in FORM IAM_ADMIN lower 'A*' 'X:Y' 1STORE ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567; do
    set_passwords 3
    printf 'IAM_AUTH_READER_%s_PASSWORD=%064d\n' "$code" 4 >> .env
    if sh deploy/up.sh 2>error; then exit 1; fi
    grep -q '产品编码' error
    cmp active.acl deploy/redis/users.acl
    check_calls ''
done
set_passwords 3
printf 'IAM_AUTH_READER_STORE_DEMO_PASSWORD=%064d\n' 3 >> .env
if sh deploy/up.sh 2>error; then exit 1; fi
grep -q '独立' error
check_calls ''
