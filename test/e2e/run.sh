#!/bin/bash
# Installs vpnportal on THIS machine and tests it with a real OpenVPN server.
# It rewrites /etc and creates users: only run it on a throwaway VM (CI).
set -euo pipefail
[ "${E2E_DESTRUCTIVE:-}" = 1 ] || { echo "set E2E_DESTRUCTIVE=1 on a disposable machine"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}vpn.test" no_proxy="${no_proxy:+$no_proxy,}vpn.test"

command -v openvpn >/dev/null || { apt-get update; apt-get install -y openvpn; }
(cd "$root" && CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/vpnportal ./cmd/vpnportal)
[ -x /usr/bin/openvpn-auth-oauth2 ] || GOBIN=/usr/bin go install github.com/jkroepke/openvpn-auth-oauth2/v2/cmd/openvpn-auth-oauth2@v2.4.2

grep -q ' vpn.test$' /etc/hosts || echo '127.0.0.1 vpn.test' >>/etc/hosts
tls=$(mktemp -d /etc/testtls.XXXXXX)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tls/ca.key" -out "$tls/ca.pem" -days 2 -subj /CN=testCA \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tls/srv.key" -out "$tls/srv.csr" -subj /CN=vpn.test 2>/dev/null
openssl x509 -req -in "$tls/srv.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 2 -out "$tls/srv.crt" \
  -extfile <(printf 'subjectAltName=DNS:vpn.test\nextendedKeyUsage=serverAuth\n') 2>/dev/null
chmod 755 "$tls"; chmod 644 "$tls/srv.key" "$tls/srv.crt" "$tls/ca.pem" # throwaway keys

cat >"$work/answers.json" <<JSON
{"config":{"domain":"vpn.test","tls_mode":"files","tls_cert":"$tls/srv.crt","tls_key":"$tls/srv.key",
"vpn_remote":"127.0.0.1","routes":["10.20.0.1"]},"admin_email":"admin@example.com","admin_login":"password"}
JSON
cd "$work"
/usr/local/bin/vpnportal setup -answers answers.json -no-systemd >setup.log

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; pkill -f "vpnportal s" || true; pkill -f "openvpn --config server.conf" || true; pkill -f "openvpn-auth-oauth2 --config" || true' EXIT
install -d -o vpnsigner -g vpnsign -m 750 /run/vpnportal-signer
runuser -u vpnsigner -- /usr/local/bin/vpnportal signer >signer.log 2>&1 & pids+=($!)
sleep 2
setpriv --reuid=vpnportal --regid=vpnportal --init-groups --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
  /usr/local/bin/vpnportal serve >portal.log 2>&1 & pids+=($!)
(cd /etc/openvpn/server && exec openvpn --config server.conf) >server.log 2>&1 & pids+=($!)
sleep 3
SSL_CERT_FILE="$tls/ca.pem" setpriv --reuid=nobody --regid=openvpn-auth-oauth2 --clear-groups \
  /usr/bin/openvpn-auth-oauth2 --config /etc/openvpn-auth-oauth2/config.yaml >auth.log 2>&1 & pids+=($!)
sleep 4
TEST_CA="$tls/ca.pem" python3 -I "$here/drive.py" | tee result.log
grep -q '^RESULT ALL PASSED' result.log || { tail -n 30 portal.log signer.log auth.log; exit 1; }
