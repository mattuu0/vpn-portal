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

// certificateFiles packages the login certificate so that nobody has to type a
// password. Both files are as sensitive as the key inside them.
//
//   - profile is an Apple configuration profile (.mobileconfig). macOS cannot
//     import a PKCS#12 with an empty password, so the profile carries a random
//     one next to the data.
//   - p12 has an empty password, for Windows' import wizard.
//
// Both use the older 3DES encoding that those importers read reliably.
func certificateFiles(b *pki.Bundle, label, id string) (p12, profile []byte, err error) {
	der, err := parsePEM(b.WebCert)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	kd, err := parsePEM(b.WebKey)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(kd)
	if err != nil {
		return nil, nil, errors.New("invalid key from signer")
	}
	if p12, err = pkcs12.LegacyDES.Encode(key, cert, nil, ""); err != nil {
		return nil, nil, err
	}
	password := auth.ReadablePassword()
	locked, err := pkcs12.LegacyDES.Encode(key, cert, nil, password)
	if err != nil {
		return nil, nil, err
	}
	return p12, mobileconfig(label, id, password, locked), nil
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
