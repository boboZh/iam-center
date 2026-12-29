#!/bin/sh
# Local IAM listener for the Store API. Keep this CA out of the OS trust store.
set -eu
umask 077
cd "$(dirname "$0")/../../.."
tls="$PWD/deploy/tls/store-local"
if [ ! -d "$tls" ]; then
    mkdir "$tls"
    (
        cd "$tls"
        openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
          -subj /CN=IAM-Store-local -days 730 -addext basicConstraints=critical,CA:TRUE \
          -keyout ca.key -out ca.pem
        issue() {
            openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
              -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
            printf '%s\n' 'basicConstraints=critical,CA:FALSE' "extendedKeyUsage=$2" "$3" > "$1.ext"
            openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
              -days 365 -extfile "$1.ext" -out "$1.pem"
        }
        issue server serverAuth subjectAltName=IP:127.0.0.1
        issue store-api clientAuth subjectAltName=DNS:store-api
    )
fi
openssl verify -CAfile "$tls/ca.pem" "$tls/server.pem" "$tls/store-api.pem"
fingerprint=$(openssl x509 -in "$tls/store-api.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr A-F a-f)
cd server
exec java -jar target/iam-center-0.0.1-SNAPSHOT.jar --spring.profiles.active=local \
  --server.address=127.0.0.1 --server.port=9443 --server.forward-headers-strategy=none \
  --server.ssl.enabled=true --server.ssl.client-auth=need \
  "--server.ssl.certificate=file:$tls/server.pem" "--server.ssl.certificate-private-key=file:$tls/server.key" \
  "--server.ssl.trust-certificate=file:$tls/ca.pem" \
  '--iam.internal.services[0].service-id=store-api' \
  '--iam.internal.services[0].product-code=STORE_COPILOT' \
  "--iam.internal.services[0].certificate-sha256=$fingerprint" \
  '--iam.internal.services[0].sources[0]=127.0.0.1/32' \
  --iam.internal.verify.per-minute.store-api=120
