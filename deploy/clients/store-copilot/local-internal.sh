#!/bin/sh
# Local IAM listener for Store API and Worker. Keep this CA out of the OS trust store.
set -eu
umask 077
cd "$(dirname "$0")/../../.."
tls="$PWD/deploy/tls/store-local"

# Never replace an existing trust root when adding a client.
if [ ! -d "$tls" ]; then
    mkdir "$tls"
    openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
      -subj /CN=IAM-Store-local -days 730 -addext basicConstraints=critical,CA:TRUE \
      -keyout "$tls/ca.key" -out "$tls/ca.pem"
fi

check_pair() {
    cert_public=$(openssl x509 -in "$1.pem" -noout -pubkey)
    key_public=$(openssl pkey -in "$1.key" -passin pass: -pubout)
    if [ "$cert_public" != "$key_public" ]; then
        echo "Certificate and key do not match: $1" >&2
        exit 1
    fi
}

ensure_leaf() {
    if [ ! -e "$1.pem" ] && [ ! -e "$1.key" ]; then
        openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
          -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
        printf '%s\n' 'basicConstraints=critical,CA:FALSE' "extendedKeyUsage=$2" "$3" > "$1.ext"
        openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
          -days 365 -extfile "$1.ext" -out "$1.pem"
    fi
    # A partial pair indicates a failed setup. Never overwrite the surviving file.
    check_pair "$1"
}

(
    cd "$tls"
    check_pair ca
    ensure_leaf server serverAuth subjectAltName=IP:127.0.0.1
    ensure_leaf store-api clientAuth subjectAltName=DNS:store-api
    ensure_leaf store-worker clientAuth subjectAltName=DNS:store-worker
    openssl verify -CAfile ca.pem -purpose sslserver -verify_ip 127.0.0.1 server.pem
    openssl verify -CAfile ca.pem -purpose sslclient store-api.pem store-worker.pem
)

fingerprint() {
    openssl x509 -in "$tls/$1.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr A-F a-f
}
api_fingerprint=$(fingerprint store-api)
worker_fingerprint=$(fingerprint store-worker)
cd server
exec java -jar target/iam-center-0.0.1-SNAPSHOT.jar --spring.profiles.active=local \
  --server.address=127.0.0.1 --server.port=9443 --server.forward-headers-strategy=none \
  --server.ssl.enabled=true --server.ssl.client-auth=need \
  "--server.ssl.certificate=file:$tls/server.pem" "--server.ssl.certificate-private-key=file:$tls/server.key" \
  "--server.ssl.trust-certificate=file:$tls/ca.pem" \
  '--iam.internal.services[0].service-id=store-api' \
  '--iam.internal.services[0].product-code=STORE_COPILOT' \
  "--iam.internal.services[0].certificate-sha256=$api_fingerprint" \
  '--iam.internal.services[0].sources[0]=127.0.0.1/32' \
  --iam.internal.verify.per-minute.store-api=120 \
  '--iam.internal.services[1].service-id=store-worker' \
  '--iam.internal.services[1].product-code=STORE_COPILOT' \
  "--iam.internal.services[1].certificate-sha256=$worker_fingerprint" \
  '--iam.internal.services[1].sources[0]=127.0.0.1/32' \
  --iam.internal.verify.per-minute.store-worker=120
