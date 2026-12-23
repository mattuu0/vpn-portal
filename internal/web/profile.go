package web

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/pki"
)

// certificates is the login certificate packaged for each importer. All of the
// files are as sensitive as the key inside them.
type certificates struct {
	windows []byte // PKCS#12 with an empty password, for Windows' import wizard
	mac     []byte // PKCS#12 locked with password: macOS cannot import an empty one
	// password opens mac; the device page shows it next to the download.
	password string
	// profile is an Apple configuration profile for iPhone. It carries the
	// password next to the data, so nothing is typed there.
	profile []byte
}

// certificateFiles uses the older 3DES encoding that those importers read
// reliably.
func certificateFiles(b *pki.Bundle, label, id string) (c certificates, err error) {
	der, err := parsePEM(b.WebCert)
	if err != nil {
		return c, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return c, err
	}
	kd, err := parsePEM(b.WebKey)
	if err != nil {
		return c, err
	}
	key, err := x509.ParsePKCS8PrivateKey(kd)
	if err != nil {
		return c, errors.New("invalid key from signer")
	}
	if c.windows, err = pkcs12.LegacyDES.Encode(key, cert, nil, ""); err != nil {
		return c, err
	}
	c.password = auth.ReadablePassword()
	if c.mac, err = pkcs12.LegacyDES.Encode(key, cert, nil, c.password); err != nil {
		return c, err
	}
	c.profile = mobileconfig(label, id, c.password, c.mac)
	return c, nil
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func escape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func mobileconfig(label, id, password string, p12 []byte) []byte {
	name := escape(label)
	return fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadVersion</key><integer>1</integer>
	<key>PayloadScope</key><string>User</string>
	<key>PayloadIdentifier</key><string>vpnportal.%[2]s</string>
	<key>PayloadUUID</key><string>%[3]s</string>
	<key>PayloadDisplayName</key><string>%[1]s</string>
	<key>PayloadDescription</key><string>VPN のログインに使う証明書です。</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key><string>com.apple.security.pkcs12</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadIdentifier</key><string>vpnportal.%[2]s.certificate</string>
			<key>PayloadUUID</key><string>%[4]s</string>
			<key>PayloadDisplayName</key><string>%[1]s</string>
			<key>PayloadCertificateFileName</key><string>login.p12</string>
			<key>Password</key><string>%[5]s</string>
			<key>PayloadContent</key><data>%[6]s</data>
		</dict>
	</array>
</dict>
</plist>
`, name, escape(id), uuid(), uuid(), password, base64.StdEncoding.EncodeToString(p12))
}
