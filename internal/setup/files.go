package setup

import (
	_ "embed"
	"fmt"
	"net/netip"
	"strings"

	"github.com/mattuu0/vpn-portal/internal/config"
)

const (
	configDir = "/etc/vpnportal"
	signerDir = "/var/lib/vpnportal-signer"
	ovpnDir   = "/etc/openvpn/server"
	authDir   = "/etc/openvpn-auth-oauth2"
	binPath   = "/usr/local/bin/vpnportal"
)

// ParseRoute accepts an address or CIDR and returns OpenVPN's "net mask" form.
func ParseRoute(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		s += "/32"
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return "", fmt.Errorf("経路は IPv4 の形式で入れてください: %q", s)
	}
	m := ^uint32(0) << (32 - p.Bits())
	return fmt.Sprintf("%s %d.%d.%d.%d", p.Masked().Addr(), byte(m>>24), byte(m>>16), byte(m>>8), byte(m)), nil
}

// ServerConf keeps traffic low by design: UDP, split tunnel (only the listed
// routes), AEAD ciphers with small overhead and infrequent keepalives.
// Compression stays off because compressing before encryption leaks (VORACLE).
func ServerConf(c *config.Config) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, `# Written by vpnportal setup. Re-running setup replaces this file.
port %d
proto udp
dev tun
topology subnet
server 10.8.0.0 255.255.255.0

ca %[2]s/ca.crt
crl-verify %[2]s/crl.pem
cert %[3]s/server.crt
key %[3]s/server.key
tls-crypt-v2 %[3]s/tls-crypt-v2.key
dh none
remote-cert-tls client
tls-version-min 1.3
data-ciphers AES-256-GCM:CHACHA20-POLY1305
allow-compression no

keepalive 25 120
persist-key
persist-tun
user nobody
group nogroup
verb 3

# Browser login: openvpn-auth-oauth2 decides over the management interface.
management 127.0.0.1 9002 %[3]s/management-password.txt
management-client-auth
auth-user-pass-optional
auth-gen-token 28800
hand-window 300
`, c.VPNPort, c.PublicDir, ovpnDir)
	for _, r := range c.Routes {
		route, err := ParseRoute(r)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "push \"route %s\"\n", route)
	}
	return b.String(), nil
}

// resultPage is what the browser shows after the VPN login.
//
//go:embed result.gohtml
var resultPage []byte

// AuthConfig is openvpn-auth-oauth2's configuration.
func AuthConfig(c *config.Config) string {
	return fmt.Sprintf(`http:
  listen: "127.0.0.1:9000"
  baseurl: "https://%[1]s/"
  template: "%[2]s/result.gohtml"
  secret: "file://%[2]s/http-secret"
oauth2:
  issuer: "https://%[1]s"
  client:
    id: "openvpn-auth-oauth2"
    secret: "file://%[2]s/client-secret"
  validate:
    expression: "openvpn.commonName == user.username"
openvpn:
  addr: "tcp://127.0.0.1:9002"
  password: "file://%[2]s/management-password.txt"
`, c.Domain, authDir)
}

const hardening = `NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
`

// Units returns the systemd files by name.
func Units(c *config.Config) map[string]string {
	creds, write := "", "/var/lib/vpnportal"
	if c.TLSMode == config.TLSFiles {
		creds = fmt.Sprintf("LoadCredential=tls.crt:%s\nLoadCredential=tls.key:%s\n", c.TLSCert, c.TLSKey)
	}
	u := map[string]string{
		"vpnportal-signer.service": `[Unit]
Description=vpnportal certificate signer (holds the CA keys, no network)

[Service]
User=vpnsigner
Group=vpnsign
RuntimeDirectory=vpnportal-signer
RuntimeDirectoryMode=0750
ExecStart=` + binPath + ` signer
Restart=on-failure
UMask=0077
PrivateNetwork=true
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=` + signerDir + " " + c.PublicDir + "\n" + hardening + `
[Install]
WantedBy=multi-user.target
`,
		"vpnportal.service": `[Unit]
Description=vpnportal web console and login
Requires=vpnportal-signer.service
After=vpnportal-signer.service network-online.target
Wants=network-online.target

[Service]
User=vpnportal
Group=vpnportal
ExecStart=` + binPath + ` serve
Restart=on-failure
` + creds + `AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=` + write + "\n" + hardening + `
[Install]
WantedBy=multi-user.target
`,
		"openvpn-auth-oauth2.service.d/vpnportal.conf": `[Unit]
After=vpnportal.service
Wants=vpnportal.service

[Service]
Restart=always
RestartSec=5
`,
	}
	if c.TLSMode == config.TLSDNS {
		u["vpnportal-renew.service"] = `[Unit]
Description=Renew the vpnportal certificate (DNS-01)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=vpnacme
Group=vpnportal
ExecStart=` + binPath + ` renew
UMask=0027
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
ReadWritePaths=` + c.ACMEData + "\n" + hardening
		u["vpnportal-renew.timer"] = `[Unit]
Description=Daily certificate check

[Timer]
OnCalendar=daily
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
`
	}
	return u
}
