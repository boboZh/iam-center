#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d /tmp/iam-acl.XXXXXX)
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf "$tmp"' EXIT
password=$(openssl rand -hex 32)
hash=$(printf %s "$password" | openssl dgst -sha256 -binary | od -An -v -tx1 | tr -d ' \n')
sed "s/__IAM_HASH__/$hash/;s/__FORM_HASH__/$hash/" deploy/redis/users.acl.template > "$tmp/users.acl"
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
set -- iam:account:ver:1 iam:tenant:2 iam:membership:1:2 iam:entitlement:2:FORM iam:session:state:3
for key do
    redis-cli -s "$tmp/socket" --user iam SET "$key" ok | grep -qx OK
    reader GET "$key" | grep -qx ok
done
[ "$(reader MGET "$@" | grep -cx ok)" = 5 ]
denied GET iam:entitlement:2:REPORT
denied MGET "$@" iam:private
denied SET "$1" bad
denied EVAL 'return 1' 0
denied CONFIG GET dir
denied ACL WHOAMI
denied KEYS '*'
