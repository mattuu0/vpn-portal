#!/bin/bash
# Gets a certificate through DNS-01 from Pebble, Let's Encrypt's test server.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
export NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1
GOBIN="$work/bin" go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.8.0 github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.8.0
(cd "$root" && go build -o "$work/bin/vpnportal" ./cmd/vpnportal)
pebble=$(cd "$root" && GOFLAGS=-mod=mod go mod download -json github.com/letsencrypt/pebble/v2@v2.8.0 | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')

"$work/bin/pebble-challtestsrv" -defaultIPv6 "" -dns01 127.0.0.1:8053 -management 127.0.0.1:8055 -http01 "" -https01 "" -tlsalpn01 "" >"$work/dns.log" 2>&1 &
dnspid=$!
(cd "$pebble" && PEBBLE_VA_NOSLEEP=1 exec "$work/bin/pebble" -config test/config/pebble-config.json -dnsserver 127.0.0.1:8053) >"$work/pebble.log" 2>&1 &
capid=$!
python3 "$here/fake_cloudflare.py" >"$work/cf.log" 2>&1 &
cfpid=$!
trap 'kill $dnspid $capid $cfpid 2>/dev/null || true' EXIT
sleep 3

mkdir "$work/acme"
echo test-token >"$work/token"
cat >"$work/config.json" <<JSON
{"domain":"vpn.example.test","tls_mode":"dns","acme_accept_tos":true,"acme_directory":"https://localhost:14000/dir",
"acme_data":"$work/acme","cloudflare_token_file":"$work/token","cloudflare_api":"http://127.0.0.1:8066"}
JSON
SSL_CERT_FILE="$pebble/test/certs/pebble.minica.pem" "$work/bin/vpnportal" renew -config "$work/config.json" -wait-dns=false
openssl x509 -in "$work/acme/fullchain.pem" -noout -ext subjectAltName | grep -q vpn.example.test
grep -q deleted "$work/cf.log"
echo "PASS DNS-01 certificate issued and challenge record removed"

# Automatic mode (TLS-ALPN-01) inside the portal; Pebble connects to port 5001.
(cd "$root" && SSL_CERT_FILE="$pebble/test/certs/pebble.minica.pem" PEBBLE_DIRECTORY=https://localhost:14000/dir \
  go test -count=1 -run TestAutoWithPebble ./internal/certs)
echo "PASS TLS-ALPN-01 certificate issued"
