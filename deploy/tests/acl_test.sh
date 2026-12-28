#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d /tmp/iam-acl.XXXXXX)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf "$tmp"' EXIT
# 用实际渲染器生成 ACL，Docker 替身保证不会碰到已有容器。
mkdir -p "$tmp/deploy/redis" "$tmp/bin"
cp deploy/up.sh "$tmp/deploy/"
cp deploy/redis/users.acl.template "$tmp/deploy/redis/"
cd "$tmp"
printf '#!/bin/sh\nexit 0\n' > bin/docker
chmod +x bin/docker
password=$(openssl rand -hex 32)
store_password=$(openssl rand -hex 32)
iam_password=$(openssl rand -hex 32)
printf 'REDIS_PASSWORD=%s\nFORM_AUTH_READER_PASSWORD=%s\nIAM_AUTH_READER_STORE_DEMO_PASSWORD=%s\n' \
    "$iam_password" "$password" "$store_password" > .env
PATH="$tmp/bin:$PATH" sh deploy/up.sh
cp deploy/redis/users.acl users.acl
redis-server --port 0 --unixsocket "$tmp/socket" --dir "$tmp" --aclfile "$tmp/users.acl" --save "" > "$tmp/log" &
pid=$!
for attempt in $(seq 1 50); do
    if [ -S "$tmp/socket" ]; then break; fi
    sleep 0.1
done
[ -S "$tmp/socket" ] || { cat "$tmp/log"; exit 1; }
export REDISCLI_AUTH="$password"
reader() {
    redis-cli -s "$tmp/socket" --user form_auth_reader --raw "$@"
}
denied() {
    reader "$@" | grep -q '^NOPERM'
}
set -- iam:account:ver:1 iam:tenant:2 iam:membership:1:2:4 iam:entitlement:2:FORM iam:session:state:3
for key do
    REDISCLI_AUTH="$iam_password" redis-cli -s "$tmp/socket" --user iam SET "$key" ok | grep -qx OK
    reader GET "$key" | grep -qx ok
done
[ "$(reader MGET "$@" | grep -cx ok)" = 5 ]
denied GET iam:membership:1:2
denied GET iam:entitlement:2:REPORT
denied MGET "$@" iam:private
denied SET "$1" bad
denied EVAL 'return 1' 0
denied CONFIG GET dir
denied ACL WHOAMI
denied KEYS '*'

REDISCLI_AUTH="$iam_password" redis-cli -s "$tmp/socket" --user iam SET iam:entitlement:2:STORE_DEMO ok | grep -qx OK
denied GET iam:entitlement:2:STORE_DEMO
store_reader() {
    REDISCLI_AUTH="$store_password" redis-cli -s "$tmp/socket" --user store_demo_auth_reader --raw "$@"
}
store_reader GET iam:membership:1:2 | grep -q '^NOPERM'
store_reader GET iam:entitlement:2:FORM | grep -q '^NOPERM'
store_reader MGET iam:account:ver:1 iam:tenant:2 iam:membership:1:2:4 iam:entitlement:2:STORE_DEMO iam:session:state:3 |
    grep -cx ok | grep -qx 5
store_reader GET iam:portal:handoff:1 | grep -q '^NOPERM'
store_reader SET iam:entitlement:2:STORE_DEMO bad | grep -q '^NOPERM'

# 微信凭据、租约和重取冷却仅 IAM 可用，两个产品的单读与批读都须拒绝。
for key in 'iam:wechat:token:{scope}' 'iam:wechat:token:{scope}:lease' 'iam:wechat:token:{scope}:cooldown'; do
    REDISCLI_AUTH="$iam_password" redis-cli -s "$tmp/socket" --user iam SET "$key" sealed NX PX 30000 | grep -qx OK
    REDISCLI_AUTH="$iam_password" redis-cli -s "$tmp/socket" --user iam EVAL \
        'if redis.call("PTTL",KEYS[1]) > 0 then return redis.call("GET",KEYS[1]) end' 1 "$key" | grep -qx sealed
    denied GET "$key"
    denied MGET iam:account:ver:1 "$key"
    store_reader GET "$key" | grep -q '^NOPERM'
    store_reader MGET iam:account:ver:1 "$key" | grep -q '^NOPERM'
done
