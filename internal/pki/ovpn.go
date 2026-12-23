package pki

import (
	"fmt"
	"strings"
)

// ClientConfig renders a self-contained .ovpn profile for one device.
func ClientConfig(b *Bundle, remote string, port int) string {
	var s strings.Builder
	fmt.Fprintf(&s, `client
dev tun
proto udp
remote %s %d
nobind
resolv-retry infinite
persist-tun
auth-nocache
remote-cert-tls server
verify-x509-name %s name
tls-version-min 1.3
data-ciphers AES-256-GCM:CHACHA20-POLY1305
verb 3
`, remote, port, ServerName)
	for _, p := range [][2]string{{"ca", b.CA}, {"cert", b.VPNCert}, {"key", b.VPNKey}, {"tls-crypt-v2", b.TLSCryptV2}} {
		fmt.Fprintf(&s, "<%s>\n%s\n</%s>\n", p[0], strings.TrimSpace(p[1]), p[0])
	}
	return s.String()
}
